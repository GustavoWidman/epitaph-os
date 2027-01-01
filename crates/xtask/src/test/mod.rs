//! `cargo xtask test`: builds what the selected boots need, runs the boots
//! in parallel QEMU instances and reports one result per test. See
//! `docs/testing.md`.

mod bench;
mod beside;
mod boot;
mod build;
mod cairn;
mod catalog;
mod console;
mod crash;
mod disks;
mod expect;
mod far_end;
mod firmware;
mod flood;
mod handover;
mod hang;
mod host_console;
mod installed;
mod journal;
mod layouts;
mod memory;
mod net;
#[cfg(test)]
mod plan;
mod profile;
mod protocol;
mod replay;
mod report;
mod seconds;
mod secrets;
mod shard;
mod soak;
mod stacks;
mod touched;
mod usb;
mod vt;

use std::cmp::Reverse;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::{ArgGroup, Args, ValueEnum};

pub(crate) use self::bench::{run as bench, Options as BenchOptions};
pub(crate) use self::build::Share;

use self::catalog::{Boot, BootKind, Kernel};
use self::handover::Refusals;
use self::report::{Entry, ExpectedFailures, Outcome, Raw, Status};
use self::seconds::Seconds;
use crate::commands::build::Flavor;
use crate::commands::DiskDevice;
use crate::platform::{Accel, AccelChoice, Target};
use crate::products;
use crate::utils::workspace_root;

#[derive(Args)]
#[command(group(ArgGroup::new("soak").multiple(true)))]
pub(crate) struct Options {
    /// Keep tests whose name holds these `::` segments in a row.
    filters: Vec<String>,
    /// Leave out matching boots and tests. May be repeated.
    #[arg(long, value_name = "FILTER")]
    skip: Vec<String>,
    /// On Linux, keep the tests that this names, instead of those that the
    /// other filters do. May be repeated.
    #[arg(long, value_name = "FILTER")]
    on_linux: Vec<String>,
    /// On Epitaph with one CPU, keep the tests that this names, instead of
    /// those that the other filters do. May be repeated.
    #[arg(long, value_name = "FILTER", conflicts_with = "cpus")]
    on_one_cpu: Vec<String>,
    /// Leave out the tests that take times to compare, but for those that a
    /// filter names.
    #[arg(long)]
    no_benches: bool,
    /// Run part I of N of the selected tests, numbered from 1.
    #[arg(long, value_name = "I/N")]
    shard: Option<shard::Shard>,
    #[arg(long, value_enum, default_value = "all")]
    arch: Arch,
    #[arg(long, value_enum, default_value = "both")]
    kernel: KernelChoice,
    /// Print the boots and tests that would run, then exit.
    #[arg(long)]
    list: bool,
    /// Write every result to this file as JSON.
    #[arg(long)]
    pub(super) json: Option<PathBuf>,
    /// QEMU instances at once; the number of CPUs by default, or 1 in soak mode.
    #[arg(long)]
    pub(super) jobs: Option<usize>,
    /// Run only the boots whose machine has this many CPUs, and give that
    /// many to a boot that runs only on request.
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
    cpus: Option<u32>,
    /// Run only the boots whose root filesystem is one of these. Each boot is
    /// in one half of the suite, which two machines can split that way.
    #[arg(long, value_enum)]
    root: Option<Root>,
    /// Run only the boots with a data disk, attached as this device, with
    /// the tests and crash points they have on virtio-blk.
    #[arg(long, value_enum)]
    disk: Option<DiskDevice>,
    /// Whether the machines run on the host's own CPUs, which is faster and
    /// the only way to time a kernel.
    #[arg(long, value_enum, default_value_t)]
    accel: AccelChoice,
    /// Boot optimized kernels, as for timing.
    #[arg(long)]
    release: bool,
    /// Boot kernels without line tables and a service manager that is not
    /// optimized as a whole, which compile faster.
    #[arg(long, conflicts_with_all = ["release", "profile", "check_heap"])]
    quick: bool,
    /// Boot optimized Epitaph kernels that sample themselves, one machine at
    /// a time unless `--jobs` says otherwise, and report where each test's
    /// time went.
    #[arg(long, conflicts_with = "soak")]
    profile: bool,
    /// Boot Epitaph kernels whose heap stops the machine when an object is
    /// freed twice or in a wrong layout, or written to while it is free.
    #[arg(long, conflicts_with_all = ["release", "profile"])]
    check_heap: bool,
    /// Have every program of Epitaph come to rest and go on every few
    /// milliseconds, as before another kernel takes over. No test may see it.
    #[arg(long, conflicts_with = "profile")]
    rests: bool,
    /// Have another kernel of Epitaph take over from the one that runs, up to
    /// three times during each test. The reasons for which none may do so yet
    /// are in `userspace/tests/handover.toml`.
    #[arg(long, conflicts_with_all = ["profile", "rests", "soak"])]
    handover: bool,
    /// The seed of the moments at which `--handover` changes the kernel, by
    /// default another one each time.
    #[arg(long, requires = "handover")]
    seed: Option<u64>,
    /// Boot what `cargo xtask products` put in this directory for these tests, and
    /// run no compiler.
    #[arg(long, value_name = "DIR")]
    products: Option<PathBuf>,
    /// Leave the disks of the boots in `build/test-runs`, for a look at what
    /// the machines wrote.
    #[arg(long)]
    keep: bool,
    /// Repeat the selected tests this many rounds on fresh boots.
    #[arg(
        long,
        group = "soak",
        value_name = "N",
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub(super) repeat: Option<u64>,
    /// Repeat the selected tests on fresh boots until this duration elapses (e.g. 30m, 8h).
    #[arg(
        long = "for",
        group = "soak",
        value_name = "DURATION",
        value_parser = soak::parse_duration
    )]
    pub(super) duration: Option<Duration>,
    /// Rotate each soak round through 1, 2, 4 and 8 CPUs, capped at the host CPU count.
    #[arg(long, conflicts_with = "cpus", requires = "soak")]
    pub(super) vary_smp: bool,
}

impl Options {
    /// The filters for `boot`.
    fn filters_on(&self, boot: &Boot) -> &[String] {
        match (boot.kernel, boot.cpus) {
            (Kernel::Linux, _) if !self.on_linux.is_empty() => &self.on_linux,
            (Kernel::Epitaph, 1) if !self.on_one_cpu.is_empty() => &self.on_one_cpu,
            _ => &self.filters,
        }
    }

    fn is_soak(&self) -> bool {
        self.repeat.is_some() || self.duration.is_some()
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum Arch {
    #[value(name = "x86_64")]
    X86_64,
    #[value(name = "aarch64")]
    Aarch64,
    All,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Root {
    Initramfs,
    Disk,
}

impl Root {
    fn of(boot: &Boot) -> Self {
        match boot.uses_disk() {
            true => Self::Disk,
            false => Self::Initramfs,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum KernelChoice {
    Epitaph,
    Linux,
    Both,
}

impl KernelChoice {
    fn kernels(self) -> Vec<Kernel> {
        match self {
            Self::Epitaph => vec![Kernel::Epitaph],
            Self::Linux => vec![Kernel::Linux],
            Self::Both => vec![Kernel::Linux, Kernel::Epitaph],
        }
    }
}

/// The test that loads and unloads kernels to see them refused.
const LOADS_KERNELS: &str = "user::kexec_refusals";
/// Tests that cannot have another kernel take over: two that load kernels, one
/// after which nobody can load one, and one that reads the messages of the
/// kernel while each try adds some.
const UNDER_ONE_KERNEL: [&str; 4] = [
    LOADS_KERNELS,
    "user::permissions",
    "user::sysctl_kexec_load_disabled",
    "user::kmsg",
];

pub(crate) fn run(options: Options) -> Result<(), String> {
    if let Some(dir) = &options.products {
        products::take(dir)?;
    }
    run_or_compile(options, None)
}

/// Makes what the compilers make for the tests that `options` name, or a share
/// of it, into the directory `dir`.
pub(crate) fn products(
    options: Options,
    boots_on: Option<Target>,
    share: Share,
    dir: &Path,
) -> Result<(), String> {
    if options.products.is_some() {
        return Err("the products are made here, and taken with `cargo xtask test`".to_string());
    }
    products::fill(dir, boots_on, || run_or_compile(options, Some(share)))
}

/// Runs the tests that `options` name, or for `products`, makes that share of
/// what the compilers make for them.
fn run_or_compile(mut options: Options, products: Option<Share>) -> Result<(), String> {
    let started = Instant::now();
    let targets = match options.arch {
        Arch::X86_64 => vec![Target::X86_64],
        Arch::Aarch64 => vec![Target::Aarch64],
        Arch::All => vec![Target::X86_64, Target::Aarch64],
    };
    let targets = targets
        .into_iter()
        .map(|target| Ok((target, options.accel.of(target)?)))
        .collect::<Result<Vec<_>, String>>()?;
    let flavor = match (options.profile, options.release) {
        (true, _) => Flavor::Profile,
        (false, true) => Flavor::Release,
        (false, false) if options.check_heap => Flavor::CheckHeap,
        (false, false) if options.quick => Flavor::Quick,
        (false, false) => Flavor::Debug,
    };
    if products.is_some() || options.products.is_some() {
        println!("products of {}", flavor.describe());
    }
    let kernels = match options.kernel {
        KernelChoice::Linux if options.profile => {
            return Err("only Epitaph has a profiler; use perf for Linux".to_string())
        }
        _ if options.profile => vec![Kernel::Epitaph],
        choice => choice.kernels(),
    };
    let scripts = catalog::scripts(flavor)?;
    let mut suites = catalog::Suites::for_filters(&mut options.filters)?;
    let journal_profile = options.profile && options.filters == ["nixos::journal_bench"];
    if journal_profile {
        suites.nixos.push(catalog::UserTest::Script(
            "journal_bench".into(),
            workspace_root().join("tests/journal/bench.sh"),
        ));
    }
    let cut = options.filters == ["journal-crash"];
    if products.is_none() && (cut || options.filters == ["journal-reboot"]) {
        suites.nixos.push(catalog::UserTest::Script(
            if cut {
                "journal_crash"
            } else {
                "journal_reboot"
            }
            .into(),
            workspace_root().join("tests/journal/reboot.sh"),
        ));
        let boots = catalog::boots(&targets, &kernels, &scripts, &suites);
        return journal::run(boots, &suites, flavor, options.list, cut);
    }
    let expected_failures = ExpectedFailures::load()?;
    let mut all = catalog::boots(&targets, &kernels, &scripts, &suites);
    if options.is_soak() {
        if options.vary_smp {
            soak::dedup_boots(&mut all);
        } else if let Some(cpus) = options.cpus {
            soak::dedup_boots(&mut all);
            all.iter_mut().for_each(|boot| boot.cpus = cpus);
        }
    } else if let Some(cpus) = options.cpus {
        all.iter_mut()
            .filter(|boot| match boot.kind {
                BootKind::Image(image) => image.on_request(),
                BootKind::Replay(_) => true,
                _ => false,
            })
            .for_each(|boot| boot.cpus = cpus);
        all.retain(|boot| boot.cpus == cpus);
    }
    all.retain(|boot| options.root.is_none_or(|root| Root::of(boot) == root));
    if let Some(disk) = options.disk {
        all.retain(|boot| boot.disk == DiskDevice::VirtioBlk && boot.uses_disk());
        all.iter_mut().for_each(|boot| boot.disk = disk);
    }
    let mut boots = Vec::new();
    let mut unmatched = Vec::new();
    for filters in [&options.filters, &options.on_linux, &options.on_one_cpu] {
        let its = all.extract_if(.., |boot| options.filters_on(boot) == filters.as_slice());
        let mut its = select(its.collect(), filters);
        unmatched.extend(exclude(&mut its, filters, &options.skip));
        boots.extend(its);
    }
    for boot in &mut boots {
        let filters = options.filters_on(boot);
        narrow(boot, filters);
        spare(boot, |name| {
            matches_any(name, &options.skip) || options.no_benches && is_idle_bench(name, filters)
        });
    }
    if boots.is_empty() {
        let mut filters = options.filters.clone();
        filters.extend(options.on_linux.iter().map(|f| format!("--on-linux {f}")));
        filters.extend(
            options
                .on_one_cpu
                .iter()
                .map(|f| format!("--on-one-cpu {f}")),
        );
        filters.extend(options.skip.iter().map(|f| format!("--skip {f}")));
        return Err(format!(
            "no tests matched filters: {}{}",
            filters.join(", "),
            options
                .cpus
                .map(|cpus| format!(" with {cpus} CPUs"))
                .unwrap_or_default()
        ));
    }

    if let Some(shard) = options.shard {
        // A name matched in another shard satisfies a positional filter.
        // Only a ktest boot can settle a name the catalog doesn't know.
        unmatched.retain(|f| {
            !boots
                .iter()
                .any(|b| b.known_names().any(|n| matches(&n, f)))
        });
        if !unmatched.is_empty() && !boots.iter().any(Boot::reports_unknown) {
            return Err(format!("no tests matched: {}", unmatched.join(", ")));
        }
        shard.keep(&mut boots, options.jobs);
        if !boots.iter().any(Boot::reports_unknown) {
            unmatched.clear();
        }
    }

    if options.list {
        for boot in &boots {
            println!("{}", boot.id());
            for name in boot
                .known_names()
                .filter(|n| !boot.shared.contains(n) && !matches_any(n, &options.skip))
            {
                println!("  {name}");
            }
            if boot.reports_unknown() {
                println!("  ktest::* (the kernel names its tests as it runs them)");
            }
        }
        return Ok(());
    }

    // A nonempty selection can leave some shards with no work.
    if boots.is_empty() {
        if let Some(path) = &options.json {
            report::write_json(&[], path)?;
        }
        return Ok(());
    }
    if options.rests {
        // The kernel's own tests are no programs.
        boots.retain(|boot| {
            boot.kernel == Kernel::Epitaph
                && !matches!(boot.kind, BootKind::Image(catalog::Image::Ktest))
        });
        for boot in &mut boots {
            boot.variant.rests = true;
            // The kernel has programs rest for whoever asks for the next one.
            boot.leave_out(LOADS_KERNELS);
        }
    }
    let refusals = options.handover.then(Refusals::load).transpose()?;
    if options.handover {
        // Only the root of these is there for the next kernel.
        boots.retain(|boot| {
            boot.kernel == Kernel::Epitaph
                && matches!(boot.kind, BootKind::Image(image) if image.runs_from_memory())
        });
        if boots.is_empty() {
            return Err("no other kernel takes over in the boots of these tests".to_string());
        }
        let seed = options.seed.unwrap_or_else(|| {
            let now = SystemTime::now().duration_since(UNIX_EPOCH);
            now.map_or(0, |now| u64::from(now.subsec_nanos()))
        });
        println!("kernels change by --seed {seed}");
        for boot in &mut boots {
            boot.variant.handover = Some(seed);
            if boot.cpus > 1 {
                boot.accel = boot.accel.of_many_kernels();
            }
            for test in UNDER_ONE_KERNEL {
                boot.leave_out(test);
            }
        }
    }
    if let Some(share) = products {
        return build::compile(&boots, &suites, flavor, share);
    }
    if options.is_soak() {
        return soak::run(
            &options,
            &boots,
            &suites,
            &expected_failures,
            &targets,
            flavor,
            unmatched,
            started,
        );
    }
    build::build(&boots, &suites, flavor)?;
    let root = workspace_root()
        .canonicalize()
        .map_err(|err| format!("failed to resolve the workspace root: {err}"))?;
    let logs = root.join("build").join("test-logs");
    let runs = root.join("build").join("test-runs");
    let profiles = root.join("build").join("profiles");
    for dir in [&logs, &runs, &profiles] {
        let _ = fs::remove_dir_all(dir);
        fs::create_dir_all(dir)
            .map_err(|err| format!("failed to create {}: {err}", dir.display()))?;
    }

    if journal_profile {
        for boot in &mut boots {
            let volume = runs.join(format!("{}-journal.img", boot.id()));
            crate::disk::journal_volume(&volume)?;
            boot.variant.journal = Some(volume);
        }
    }
    let jobs = options
        .jobs
        .or(options.profile.then_some(1))
        .or_else(|| thread::available_parallelism().ok().map(|n| n.get()))
        .unwrap_or(1)
        .clamp(1, boots.iter().map(Boot::machines).sum::<usize>().max(1));
    println!("\nrunning {} boots, {jobs} machines at a time", boots.len());
    for (target, accel) in &targets {
        println!("{} CPUs: {}", target.as_str(), accel.as_str());
    }
    let runner = Runner {
        options: &options,
        expected_failures,
        refusals,
        logs,
        runs,
        profiles,
        jobs,
    };
    let mut found = runner.run(&boots, "");
    let again = second_chances(&boots, &found);
    if !again.is_empty() {
        println!("\nrunning what failed on Linux once more");
        let (places, again): (Vec<usize>, Vec<Boot>) = again.into_iter().unzip();
        for (place, second) in places.into_iter().zip(runner.run(&again, ".again")) {
            report::forgive(&mut found[place], &second);
        }
    }
    // A failed prerequisite fails every shard that needs it, even when
    // another shard counts its result. Wait for retries before deciding.
    let failed = found
        .iter()
        .flatten()
        .filter(|e| e.outcome.failed())
        .count();
    for (boot, entries) in boots.iter().zip(&mut found) {
        entries.retain(|e| !boot.shared.contains(&e.raw.name));
    }
    let mut entries: Vec<Entry> = found.into_iter().flatten().collect();

    entries.sort_by(|a, b| {
        (a.kernel, a.target, a.cpus, &a.raw.name).cmp(&(b.kernel, b.target, b.cpus, &b.raw.name))
    });
    if let Some(path) = &options.json {
        report::write_json(&entries, path)?;
    }
    println!(
        "{}",
        report::summary(&entries, started.elapsed(), boots.len())
    );
    if failed > 0 {
        return Err(format!("{failed} test(s) failed"));
    }
    unmatched.retain(|filter| !entries.iter().any(|e| matches(&e.raw.name, filter)));
    if !unmatched.is_empty() {
        return Err(format!("no tests matched: {}", unmatched.join(", ")));
    }
    Ok(())
}

/// What every boot of a run shares.
struct Runner<'a> {
    options: &'a Options,
    expected_failures: ExpectedFailures,
    /// With kernels that change.
    refusals: Option<Refusals>,
    logs: PathBuf,
    runs: PathBuf,
    profiles: PathBuf,
    /// Machines at once.
    jobs: usize,
}

/// The boots that are left, and the room for them.
struct Queue<'a> {
    state: Mutex<Waiting<'a>>,
    more: Condvar,
    /// All the room, in [halves](Boot::halves) of a machine.
    room: usize,
}

struct Waiting<'a> {
    /// Each with its place among all boots.
    boots: Vec<(usize, &'a Boot<'a>)>,
    free: usize,
}

/// The order in which `boots` start, each with its place among them. One that
/// takes long and starts last would run on alone at the end. One with another
/// machine beside it would do so as well: it takes the room of one and a half,
/// and what others leave when they end is that of one.
fn in_order<'a>(
    boots: &'a [Boot<'a>],
    takes: impl Fn(&Boot) -> Duration,
) -> Vec<(usize, &'a Boot<'a>)> {
    let mut all: Vec<_> = boots.iter().enumerate().collect();
    all.sort_by_key(|(_, boot)| Reverse((boot.halves(), takes(boot))));
    all
}

/// The room that a boot has until this goes.
struct Taken<'q, 'a> {
    queue: &'q Queue<'a>,
    halves: usize,
}

impl<'a> Queue<'a> {
    /// One that hands out `boots` in their order, for `jobs` machines at once.
    fn new(boots: Vec<(usize, &'a Boot<'a>)>, jobs: usize) -> Self {
        let room = 2 * jobs;
        let state = Waiting { boots, free: room };
        Self {
            state: Mutex::new(state),
            more: Condvar::new(),
            room,
        }
    }

    /// The room of `boot`, which is all if it needs more.
    fn halves(&self, boot: &Boot) -> usize {
        boot.halves().min(self.room)
    }

    /// Waits until there is room for one of the boots that are left. One with
    /// another machine beside it lets those behind it go first while there is
    /// only room for them.
    fn next(&self) -> Option<(usize, &'a Boot<'a>, Taken<'_, 'a>)> {
        let mut state = self.state.lock().unwrap();
        while !state.boots.is_empty() {
            let free = state.free;
            let mut boots = state.boots.iter();
            if let Some(at) = boots.position(|(_, boot)| self.halves(boot) <= free) {
                let (place, boot) = state.boots.remove(at);
                let halves = self.halves(boot);
                state.free -= halves;
                let taken = Taken {
                    queue: self,
                    halves,
                };
                return Some((place, boot, taken));
            }
            state = self.more.wait(state).unwrap();
        }
        None
    }
}

impl Drop for Taken<'_, '_> {
    fn drop(&mut self) {
        self.queue.state.lock().unwrap().free += self.halves;
        // There may be room for two now, or nothing left to wait for.
        self.queue.more.notify_all();
    }
}

impl Runner<'_> {
    /// Runs `boots`, printing each result as its boot ends, and returns what
    /// each of them found. `suffix` sets their logs apart from those of
    /// another run of the same boots.
    fn run(&self, boots: &[Boot], suffix: &str) -> Vec<Vec<Entry>> {
        let seconds = Seconds::load();
        let queue = Queue::new(in_order(boots, |boot| seconds.of(boot)), self.jobs);
        let (tx, rx) = mpsc::channel();
        let mut found: Vec<Vec<Entry>> = boots.iter().map(|_| Vec::new()).collect();
        thread::scope(|scope| {
            for _ in 0..self.jobs {
                let tx = tx.clone();
                let queue = &queue;
                scope.spawn(move || {
                    while let Some((place, boot, _room)) = queue.next() {
                        let log = self.logs.join(format!("{}{suffix}.log", boot.id()));
                        let run = self.runs.join(boot.id());
                        let report = boot::run(boot, &run, &log);
                        if !self.options.keep {
                            let _ = fs::remove_dir_all(run);
                        }
                        let taken = self
                            .options
                            .profile
                            .then(|| profile::take(boot, &log, &self.profiles));
                        let _ = tx.send((place, log, report, taken));
                    }
                });
            }
            drop(tx);
            for (place, log, report, taken) in rx {
                let boot = &boots[place];
                found[place] = self.judge(boot, report, &log);
                for entry in &found[place] {
                    if boot.shared.contains(&entry.raw.name) {
                        println!("prerequisite {}", report::line(entry));
                    } else {
                        println!("{}", report::line(entry));
                    }
                }
                match taken {
                    Some(Ok(profiles)) => profiles.iter().for_each(|shown| println!("\n{shown}")),
                    Some(Err(why)) => eprintln!("no profile of {}: {why}", boot.id()),
                    None => {}
                }
            }
        });
        found
    }

    /// The results of `boot` that the filters ask for, held against the list
    /// of expected failures.
    fn judge(&self, boot: &Boot, report: boot::Report, log: &Path) -> Vec<Entry> {
        let mut entries = judge(self.options, &self.expected_failures, boot, report, log);
        if let Some(refusals) = &self.refusals {
            for entry in &mut entries {
                entry.outcome = refusals.judge(entry.outcome, &mut entry.raw);
            }
        }
        entries
    }
}

/// The results of `boot` that the filters ask for, held against the list
/// of expected failures.
pub(super) fn judge(
    options: &Options,
    expected_failures: &ExpectedFailures,
    boot: &Boot,
    report: boot::Report,
    log: &Path,
) -> Vec<Entry> {
    let boot_name = boot.name();
    let results = report.results.into_iter();
    results
        .filter(|raw| is_told(raw, boot, options.filters_on(boot)))
        .filter(|raw| !matches_any(&raw.name, &options.skip))
        .map(|raw| {
            let outcome = expected_failures.outcome(boot.kernel, boot.target, &raw);
            let tail = (raw.name == boot_name && outcome == Outcome::Fail)
                .then(|| report.tail.clone())
                .flatten();
            Entry {
                kernel: boot.kernel,
                target: boot.target,
                cpus: boot.cpus,
                raw,
                outcome,
                log: log.to_path_buf(),
                tail,
            }
        })
        .collect()
}

/// Whether a run with `filters` tells of `raw`. A filter that names the boot has
/// it run all of its tests, see [`narrow`]. A script that failed may be why a
/// test beside it did, which waited for what the script was to type.
fn is_told(raw: &Raw, boot: &Boot, filters: &[String]) -> bool {
    let failed_script =
        raw.status == Status::Fail && boot.scripts.iter().any(|script| script.name == raw.name);
    failed_script
        || raw.name == boot.name()
        || filters.is_empty()
        || matches_any(&boot.name(), filters)
        || matches_any(&raw.name, filters)
}

/// The most boots of Linux that a run does again. When more than these fail,
/// it is not by chance, and a run has to end in time.
const SECOND_CHANCES: usize = 3;

/// The boots of Linux in which a test failed, narrowed to what failed, each
/// with its place in `boots`.
///
/// Linux says whether a test is right, not whether Epitaph is. A test that
/// passes there the second time was put off by a busy host or by a bug of
/// Linux that strikes now and then. The same failure on Epitaph is a bug to
/// find, however rare, so Epitaph never gets a second chance.
fn second_chances<'a>(boots: &[Boot<'a>], found: &[Vec<Entry>]) -> Vec<(usize, Boot<'a>)> {
    let mut again = Vec::new();
    for (place, (boot, entries)) in boots.iter().zip(found).enumerate() {
        let failed: Vec<String> = entries
            .iter()
            .filter(|entry| entry.outcome == Outcome::Fail)
            .map(|entry| entry.raw.name.clone())
            .collect();
        if boot.kernel == Kernel::Linux && !failed.is_empty() {
            let mut boot = boot.clone();
            narrow(&mut boot, &failed);
            again.push((place, boot));
        }
    }
    if again.len() > SECOND_CHANCES {
        again.clear();
    }
    again
}

/// The boots a filter can reach: those holding a known name it matches,
/// and those whose tests only the guest names when a filter matches no
/// known name at all.
fn select<'a>(boots: Vec<Boot<'a>>, filters: &[String]) -> Vec<Boot<'a>> {
    // A boot that runs on request needs a filter that names its image.
    let boots: Vec<Boot> = boots
        .into_iter()
        .filter(|boot| match boot.kind {
            // CI emulates aarch64, and the x86_64 runs boot this adapter
            // already, so aarch64 boots it only when asked.
            BootKind::Image(catalog::Image::UsbNet)
                if boot.target == Target::Aarch64 && filters.is_empty() =>
            {
                false
            }
            BootKind::Image(image) if image.on_request() => filters
                .iter()
                .any(|filter| filter.split("::").any(|part| part == image.as_str())),
            BootKind::Replay(_) => filters.iter().any(|filter| filter.starts_with("replay")),
            _ => true,
        })
        .collect();
    if filters.is_empty() {
        return boots;
    }
    let unknown = filters.iter().any(|filter| {
        !boots
            .iter()
            .flat_map(|boot| boot.known_names().collect::<Vec<_>>())
            .any(|name| matches(&name, filter))
    });
    boots
        .into_iter()
        .filter(|boot| {
            boot.known_names().any(|name| matches_any(&name, filters))
                || (unknown && boot.reports_unknown())
        })
        .collect()
}

/// A positional filter that matched something we skip is accounted for,
/// even though that name won't appear in the results. Keep prerequisites
/// inside a surviving boot, such as the lease the other network tests use.
fn exclude<'a>(boots: &mut Vec<Boot>, filters: &'a [String], skip: &[String]) -> Vec<&'a str> {
    let mut unmatched: Vec<_> = filters.iter().map(String::as_str).collect();
    if skip.is_empty() {
        return unmatched;
    }
    unmatched.retain(|filter| !matches_any(filter, skip));
    if !filters.is_empty() && unmatched.is_empty() {
        boots.clear();
        return unmatched;
    }
    boots.retain(|boot| {
        // What a boot is for alone names it as well.
        let script = boot.scripts.iter().find(|script| script.is_alone());
        let alone = script
            .map(|script| script.name.as_str())
            .or(boot.variant.alone);
        let omit =
            matches_any(&boot.name(), skip) || alone.is_some_and(|name| matches_any(name, skip));
        if filters.is_empty() {
            return !omit;
        }
        let mut keep = boot.reports_unknown();
        for name in boot.known_names() {
            if omit || matches_any(&name, skip) {
                unmatched.retain(|filter| !matches(&name, filter));
            } else if matches_any(&name, filters) {
                keep = true;
            }
        }
        !omit && keep
    });
    unmatched
}

/// Whether `name` is a test that takes times, and no filter ends in its name.
fn is_idle_bench(name: &str, filters: &[String]) -> bool {
    let last = |name: &str| name.rsplit("::").next().map(str::to_string);
    let is_bench =
        |test: &String| test == "bench" || test.starts_with("bench_") || test.ends_with("_bench");
    last(name).is_some_and(|test| {
        is_bench(&test)
            && !filters
                .iter()
                .any(|filter| last(filter).as_ref() == Some(&test))
    })
}

/// Has the guest of `boot` leave out the tests that `is_skipped` says, but for
/// those that others need: one of a pair, and the lease of a network card. The
/// checks of the host look at what all tests leave.
fn spare(boot: &mut Boot, is_skipped: impl Fn(&str) -> bool) {
    let BootKind::Image(image) = boot.kind else {
        return;
    };
    let is_needed = |name: &String| {
        PAIRS.iter().any(|pair| pair.contains(&name.as_str()))
            || image.card().is_some() && name.ends_with(&format!("::{}", net::FIRST_TEST))
            || image.host_checks().contains(&name.as_str())
            || image.host_tests().contains(&name.as_str())
    };
    let skipped: Vec<String> = boot
        .expected
        .iter()
        .filter(|name| is_skipped(name) && !is_needed(name))
        .cloned()
        .collect();
    for name in skipped {
        boot.leave_out(&name);
    }
}

/// Tests that run only together: what the host does and the guest's end of it,
/// and a step with the one before.
const PAIRS: [[&str; 2]; 10] = [
    ["disk::vfat_host", "disk::vfat"],
    ["usbnet::hostfwd_host", "usbnet::hostfwd"],
    ["e1000e::hostfwd_host", "e1000e::hostfwd"],
    ["igb::hostfwd_host", "igb::hostfwd"],
    [net::HOSTFWD_TEST, "net::hostfwd"],
    ["console::console_input", "ktest::console::echo"],
    ["nixos::beside_disk", "nixos::beside"],
    ["nixos::switch_home", "nixos::switch_home_back"],
    ["nixos::switch_scripts", "nixos::switch_scripts_back"],
    ["nixos::switch_units", "nixos::switch_units_back"],
];

/// Measurements that judge nothing and take long, and boots that need the
/// monitor to drive a local console. Run these only when a filter names
/// them.
const OPT_IN: [&str; 16] = [
    "bench_group_stream",
    "bench_ip_programs",
    "bench_proxy",
    "screen_panic",
    "vt_login",
    "console_throughput",
    "connections_bench",
    "datagrams_bench",
    "console_bench",
    "bench_memory",
    "fuse_bench",
    "gap_bench",
    "memory_bench",
    "memory_idle",
    "swap::timings",
    "swap::crypt_timings",
];

/// Tests that take too long where the CPUs are emulated, most of them because
/// they time a kernel, which such a machine says nothing about. There they run
/// only when a filter names them.
const OPT_IN_EMULATED: [&str; 7] = [
    "swap::crowd",
    "swap::crowd_beside_server",
    "disk::bench_direct_reads",
    "disk::bench_file_data",
    "disk::bench_synced_writes",
    "disk::bench_syncs_beside_names",
    "disk::bench_syncs_beside_stream",
];

/// Exercise both DMA directions, carrier and the driver's public settings.
/// Other network scripts still run on these cards when named explicitly.
const CARD_TESTS: [&str; 6] = ["dhcp", "bql", "curl", "ethtool", "link", "mac"];

/// Has `boot` run only the tests the filters name. It runs all of them but the
/// [`OPT_IN`] and the [`OPT_IN_EMULATED`] when a filter names the boot itself,
/// or nothing but the host's checks of what the tests leave.
fn narrow(boot: &mut Boot, filters: &[String]) {
    let BootKind::Image(image) = boot.kind else {
        return;
    };
    if matches!(image, catalog::Image::E1000e | catalog::Image::Igb) {
        let suite = image.as_str();
        boot.expected.retain(|name| {
            CARD_TESTS.iter().any(|test| matches(name, test))
                || filters.iter().any(|f| {
                    f != suite
                        && (matches(name, f)
                            || PAIRS.iter().any(|pair| {
                                pair.contains(&name.as_str()) && pair.iter().any(|n| matches(n, f))
                            }))
                })
        });
    }
    let names_test = boot
        .known_names()
        .filter(|name| !image.host_checks().contains(&name.as_str()))
        .any(|name| matches_any(&name, filters));
    if filters.is_empty()
        || matches_any(&boot.name(), filters)
        || !(names_test || boot.reports_unknown())
    {
        let emulated = OPT_IN_EMULATED.iter().filter(|_| boot.accel == Accel::Tcg);
        let opt_in: Vec<&&str> = OPT_IN.iter().chain(emulated).collect();
        let is_opt_in = |name: &str| opt_in.iter().any(|it| matches(name, it));
        boot.scripts.retain(|script| !is_opt_in(&script.name));
        let left_out = boot.expected.extract_if(.., |name| is_opt_in(name));
        boot.without.extend(left_out);
        return;
    }
    boot.only = filters.to_vec();
    for pair in PAIRS {
        if pair.iter().any(|name| matches_any(name, filters)) {
            boot.only.extend(pair.map(str::to_string));
        }
    }
    if image.card().is_some() {
        // It leases the address the others use.
        boot.only
            .push(format!("{}::{}", image.as_str(), net::FIRST_TEST));
    }
    let only = &boot.only;
    boot.expected.retain(|name| matches_any(name, only));
    boot.scripts
        .retain(|script| matches_any(&script.name, only));
    if boot.variant.alone.is_some() {
        // The other tests named run in the ordinary boot of the image.
        boot.only = boot.expected.clone();
    }
    shorten(boot, image);
}

/// Linux cuts its command line at 2048 bytes, and there is more on it than the
/// names of tests. A user boot with too many has all run that its initramfs
/// has, which are those that its run has for any of the user boots.
fn shorten(boot: &mut Boot, image: catalog::Image) {
    if image == catalog::Image::User && boot.only.join(",").len() > 1000 {
        boot.only = vec![image.as_str().into()];
    }
}

fn matches_any(name: &str, filters: &[String]) -> bool {
    filters.iter().any(|filter| matches(name, filter))
}

/// Whether the `::` segments of `filter` appear in a row in `name`.
fn matches(name: &str, filter: &str) -> bool {
    let name: Vec<&str> = name.split("::").collect();
    let filter: Vec<&str> = filter.split("::").collect();
    name.windows(filter.len()).any(|window| window == filter)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn disk_boot(image: catalog::Image, names: &[&str]) -> Boot<'static> {
        Boot {
            kernel: Kernel::Linux,
            target: Target::Aarch64,
            accel: Accel::Tcg,
            cpus: 4,
            disk: DiskDevice::VirtioBlk,
            kind: BootKind::Image(image),
            scripts: vec![],
            expected: names.iter().map(|name| name.to_string()).collect(),
            only: vec![],
            without: vec![],
            shared: vec![],
            variant: catalog::Variant::default(),
        }
    }

    #[test]
    fn a_boot_that_fits_goes_ahead_of_one_with_another_beside_it() {
        let one = disk_boot(catalog::Image::Disk, &["disk::reads"]);
        let mut two = one.clone();
        two.variant.alone = Some(catalog::NFS_TESTS[0]);
        let queue = |boots: &[&'static str], jobs| {
            let boots = boots.iter().enumerate();
            let boots = boots.map(|(at, own)| (at, if *own == "two" { &two } else { &one }));
            Queue::new(boots.collect(), jobs)
        };
        let all = queue(&["one", "two", "two", "one", "two"], 3);
        let next = || all.next().map(|(at, _, room)| (at, room));
        let (first, second) = (next().unwrap(), next().unwrap());
        assert_eq!((first.0, second.0), (0, 1));
        // There is room for one alone.
        drop(first);
        let third = next().unwrap();
        assert_eq!(third.0, 2);
        drop(second);
        // And for one with a machine beside it, but the other comes first.
        let fourth = next().unwrap();
        assert_eq!(fourth.0, 3);
        drop(third);
        assert_eq!(next().unwrap().0, 4);
        assert!(next().is_none());

        // One that needs more than there is has all of it.
        let all = queue(&["two", "one"], 1);
        let places = [(); 3].map(|()| all.next().map(|(at, ..)| at));
        assert_eq!(places, [Some(0), Some(1), None]);
    }

    #[test]
    fn those_with_another_beside_them_start_first_and_then_the_longest() {
        let one = |name| disk_boot(catalog::Image::Disk, &[name]);
        let two = |name| {
            let mut boot = one(name);
            boot.variant.alone = Some(catalog::NFS_TESTS[0]);
            boot
        };
        let boots = [one("9"), one("100"), two("5"), two("20"), one("60")];
        let takes = |boot: &Boot| Duration::from_secs(boot.expected[0].parse().unwrap());
        let places = in_order(&boots, takes).into_iter().map(|(at, _)| at);
        assert_eq!(places.collect::<Vec<_>>(), [3, 2, 1, 4, 0]);
    }

    #[test]
    fn a_script_that_failed_is_told_of_though_nobody_named_it() {
        let script = expect::parse("types", "boot disk\nexpect ready\n", true).unwrap();
        let mut boot = disk_boot(catalog::Image::Disk, &["disk::reads"]);
        boot.scripts = vec![&script];
        let filters = ["disk::reads".to_string()];
        let failed = |name: &str| Raw::fail(name.to_string(), None, "it did".to_string());
        assert!(is_told(&failed("console::types"), &boot, &filters));
        assert!(is_told(&failed("disk::reads"), &boot, &filters));
        assert!(!is_told(&failed("disk::writes"), &boot, &filters));
        let passed = Raw::pass("console::types".to_string(), Duration::ZERO);
        assert!(!is_told(&passed, &boot, &filters));
    }

    #[test]
    fn a_filter_that_names_a_boot_tells_of_all_its_tests() {
        let boot = disk_boot(catalog::Image::NixosMixed, &["nixos::home_mixed"]);
        let failed = Raw::fail("nixos::home_mixed".to_string(), None, "it did".to_string());
        for (filter, told) in [
            ("nixos-mixed", true),
            ("boot::nixos-mixed", true),
            ("home_mixed", true),
            ("boot::kexec", false),
        ] {
            assert_eq!(is_told(&failed, &boot, &[filter.into()]), told, "{filter}");
        }
    }

    #[test]
    fn a_boot_for_one_test_runs_it_alone() {
        let scripts = catalog::scripts(Flavor::Debug).unwrap();
        let suites = catalog::Suites::load().unwrap();
        for filters in [vec![], vec!["user"], vec!["user::headless_vt", "user::vt"]] {
            let filters: Vec<String> = filters.into_iter().map(str::to_string).collect();
            let all = catalog::boots(
                &[(Target::Aarch64, Accel::Tcg)],
                &[Kernel::Linux],
                &scripts,
                &suites,
            );
            let boots = select(all, &filters).into_iter().filter_map(|mut boot| {
                narrow(&mut boot, &filters);
                (boot.kind == BootKind::Image(catalog::Image::User)).then_some(boot)
            });
            let (alone, ordinary): (Vec<_>, Vec<_>) =
                boots.partition(|boot| boot.variant.alone.is_some());
            let tests: Vec<_> = alone.iter().flat_map(|boot| &boot.only).collect();
            let own = || {
                let own = catalog::OWN_BOOT.into_iter();
                own.filter(|name| name.starts_with("user::"))
            };
            let wanted: Vec<_> = match filters.len() {
                2 => own().take(1).collect(),
                _ => own().collect(),
            };
            assert_eq!(tests, wanted);
            assert_eq!(ordinary.len(), 1);
            let without = &ordinary[0].without;
            assert!(own().all(|own| without.iter().any(|name| name == own)));
        }
    }

    #[test]
    fn skipping_a_boot_accounts_for_its_tests_but_not_unknown_filters() {
        let mut boots = vec![
            disk_boot(catalog::Image::Swap, &["swap::touch"]),
            disk_boot(catalog::Image::Disk, &["disk::fsck"]),
        ];
        let filters = ["touch".into(), "disk".into(), "typo".into()];
        let unmatched = exclude(&mut boots, &filters, &["boot::swap".into()]);
        assert_eq!(unmatched, ["disk", "typo"]);
        assert_eq!(boots.len(), 1);
        assert_eq!(boots[0].name(), "boot::disk");
    }

    #[test]
    fn skips_remove_only_matching_results_until_the_last_match_is_gone() {
        let mut boots = vec![disk_boot(
            catalog::Image::Swap,
            &["swap::touch", "swap::off"],
        )];
        let filters = ["touch".into(), "off".into()];
        let skip = ["swap::touch".into(), "unused".into()];
        assert_eq!(exclude(&mut boots, &filters, &skip), ["off"]);
        assert_eq!(boots.len(), 1);
        assert!(!matches_any("swap::off", &skip));
        assert!(matches_any("swap::touch", &skip));
        exclude(
            &mut boots,
            &filters,
            &["swap::touch".into(), "swap::off".into()],
        );
        assert!(boots.is_empty());
    }

    #[test]
    fn a_skipped_test_does_not_run_unless_another_needs_it() {
        let names = ["net::dhcp", "net::curl", "net::link", "net::hostfwd"];
        let mut boot = disk_boot(catalog::Image::Net, &names);
        let skip = ["dhcp", "curl", "hostfwd"].map(str::to_string);
        spare(&mut boot, |name| matches_any(name, &skip));
        assert_eq!(boot.expected, ["net::dhcp", "net::link", "net::hostfwd"]);
        assert_eq!(boot.without, ["net::curl"]);
        let mut boot = disk_boot(catalog::Image::Swap, &["swap::touch", "swap::fsck"]);
        spare(&mut boot, |name| matches(name, "swap"));
        assert_eq!(boot.expected, ["swap::fsck"]);
    }

    #[test]
    fn a_bench_is_idle_unless_a_filter_names_it() {
        let filters = ["user".into(), "store::bench".into()];
        for (name, is_idle) in [
            ("user::wake_bench", true),
            ("disk::bench_walks", true),
            ("nix::bench", false),
            ("store::bench", false),
            ("user::benches", false),
        ] {
            assert_eq!(is_idle_bench(name, &filters), is_idle, "{name}");
        }
    }

    #[test]
    fn linux_and_one_cpu_have_filters_of_their_own() {
        #[derive(clap::Parser)]
        struct Line {
            #[command(flatten)]
            options: Options,
        }
        let line = "xtask user --on-linux user::rseq --on-one-cpu ktest";
        let mut options = <Line as clap::Parser>::parse_from(line.split(' ')).options;
        let mut boot = disk_boot(catalog::Image::User, &[]);
        assert_eq!(options.filters_on(&boot), ["user::rseq"]);
        boot.kernel = Kernel::Epitaph;
        assert_eq!(options.filters_on(&boot), ["user"]);
        boot.cpus = 1;
        assert_eq!(options.filters_on(&boot), ["ktest"]);
        options.on_one_cpu.clear();
        assert_eq!(options.filters_on(&boot), ["user"]);
    }

    #[test]
    fn a_skip_leaves_out_the_boot_that_is_for_the_test_alone() {
        let scripts = catalog::scripts(Flavor::Debug).unwrap();
        let suites = catalog::Suites::load().unwrap();
        let ids = |filters: &[&str], skip: &[&str]| -> Vec<String> {
            let filters: Vec<_> = filters.iter().map(|it| it.to_string()).collect();
            let skip: Vec<_> = skip.iter().map(|it| it.to_string()).collect();
            let targets = [(Target::Aarch64, Accel::Tcg)];
            let all = catalog::boots(&targets, &[Kernel::Epitaph], &scripts, &suites);
            let mut boots = select(all, &filters);
            exclude(&mut boots, &filters, &skip);
            boots.iter().map(Boot::id).collect()
        };
        for (filter, test, id) in [
            ("default", "console::slow_disk", "smp4-console-slow_disk"),
            ("kexec", "kexec::units", "smp4-kexec-units"),
            ("user", "user::nfs_away", "smp4-boot-nfs_away"),
        ] {
            let id = format!("epitaph-aarch64-{id}");
            assert!(ids(&[filter], &[]).contains(&id), "{id}");
            let left = ids(&[filter], &[test]);
            assert!(!left.contains(&id) && !left.is_empty(), "{id}");
            assert!(!ids(&[], &[test]).contains(&id), "{id}");
        }
        // One of them names the others by the boot, and one by its checks.
        for filter in ["kexec", "boot::kexec"] {
            let all = ids(&[filter], &[]);
            assert_eq!(all.len(), catalog::KEXEC_APART.len() + 1);
        }
        assert_eq!(
            ids(&["kexec::fsck"], &[]),
            ["epitaph-aarch64-smp4-boot-kexec"]
        );
    }

    #[test]
    fn a_kernel_test_runs_only_in_the_ordinary_boots() {
        let scripts = catalog::scripts(Flavor::Debug).unwrap();
        let select = |filter: &str| {
            let all = catalog::boots(
                &[(Target::Aarch64, Accel::Tcg)],
                &[Kernel::Epitaph],
                &scripts,
                &catalog::Suites::load().unwrap(),
            );
            let mut ids: Vec<_> = select(all, &[filter.into()]).iter().map(Boot::id).collect();
            ids.sort();
            ids
        };
        assert_eq!(
            select("mm::heap_churn"),
            [
                "epitaph-aarch64-smp1-boot-ktest",
                "epitaph-aarch64-smp4-boot-ktest"
            ]
        );
        assert_eq!(
            select("console::late_cpu"),
            [
                "epitaph-aarch64-smp1-console-late_cpu",
                "epitaph-aarch64-smp4-console-late_cpu"
            ]
        );
    }

    #[test]
    fn an_emulated_boot_leaves_out_what_takes_too_long_there() {
        let narrowed = |accel, filter: &str| {
            let mut boot = disk_boot(catalog::Image::Swap, &["swap::crowd", "swap::hog"]);
            boot.accel = accel;
            narrow(&mut boot, &[filter.to_string()]);
            boot.expected
        };
        assert_eq!(narrowed(Accel::Tcg, "swap"), ["swap::hog"]);
        assert_eq!(narrowed(Accel::Tcg, "swap::crowd"), ["swap::crowd"]);
        let native = narrowed(Accel::Kvm, "swap");
        assert_eq!(native, ["swap::crowd", "swap::hog"]);
    }

    #[test]
    fn filters_match_whole_segments_in_a_row() {
        assert!(matches("ktest::mm::heap_churn", "mm"));
        assert!(matches("ktest::mm::heap_churn", "ktest::mm"));
        assert!(matches("ktest::mm::heap_churn", "mm::heap_churn"));
        assert!(!matches("ktest::user_mm::fork", "mm"));
        assert!(!matches("ktest::mm::heap_churn", "ktest::heap_churn"));
    }
}
