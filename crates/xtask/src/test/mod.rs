//! `cargo xtask test`: builds what the selected boots need, runs the boots
//! in parallel QEMU instances and reports one result per test. See
//! `docs/testing.md`.

mod boot;
mod build;
mod catalog;
mod crash;
mod expect;
mod hang;
mod names;
mod net;
mod profile;
mod protocol;
mod report;

use std::collections::VecDeque;
use std::fs;
use std::path::PathBuf;
use std::sync::{mpsc, Mutex};
use std::thread;
use std::time::Instant;

use clap::{Args, ValueEnum};

use self::catalog::{Boot, BootKind, Image, Kernel};
use self::report::{Entry, ExpectedFailures, Outcome};
use crate::commands::build::Flavor;
use crate::commands::DiskDevice;
use crate::platform::{AccelChoice, Target};
use crate::utils::workspace_root;

#[derive(Args)]
pub(crate) struct Options {
    /// Keep tests whose name holds these `::` segments in a row.
    filters: Vec<String>,
    #[arg(long, value_enum, default_value = "all")]
    arch: Arch,
    #[arg(long, value_enum, default_value = "both")]
    kernel: KernelChoice,
    /// Print the boots and tests that would run, then exit.
    #[arg(long)]
    list: bool,
    /// Write every result to this file as JSON.
    #[arg(long)]
    json: Option<PathBuf>,
    /// QEMU instances at once; the number of CPUs by default.
    #[arg(long)]
    jobs: Option<usize>,
    /// Run only the boots whose machine has this many CPUs.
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
    /// Boot optimized Epitaph kernels that sample themselves, one machine at
    /// a time unless `--jobs` says otherwise, and report where each test's
    /// time went.
    #[arg(long)]
    profile: bool,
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

pub(crate) fn run(options: Options) -> Result<(), String> {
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
        (false, false) => Flavor::Debug,
    };
    let kernels = match options.kernel {
        KernelChoice::Linux if options.profile => {
            return Err("only Epitaph has a profiler; use perf for Linux".to_string())
        }
        _ if options.profile => vec![Kernel::Epitaph],
        KernelChoice::Epitaph => vec![Kernel::Epitaph],
        KernelChoice::Linux => vec![Kernel::Linux],
        KernelChoice::Both => vec![Kernel::Linux, Kernel::Epitaph],
    };
    let scripts = catalog::scripts()?;
    let suites = catalog::Suites::load()?;
    let expected_failures = ExpectedFailures::load()?;
    let mut all = catalog::boots(&targets, &kernels, &scripts, &suites);
    all.retain(|boot| options.cpus.is_none_or(|cpus| boot.cpus == cpus));
    all.retain(|boot| options.root.is_none_or(|root| Root::of(boot) == root));
    if let Some(disk) = options.disk {
        all.retain(|boot| boot.disk == DiskDevice::VirtioBlk && boot.uses_disk());
        all.iter_mut().for_each(|boot| boot.disk = disk);
    }
    let mut boots = select(all, &options.filters);
    for boot in &mut boots {
        narrow(boot, &options.filters);
    }
    if boots.is_empty() {
        return Err(format!(
            "no tests matched filters: {}{}",
            options.filters.join(", "),
            options
                .cpus
                .map(|cpus| format!(" with {cpus} CPUs"))
                .unwrap_or_default()
        ));
    }

    if options.list {
        for boot in &boots {
            println!("{}", boot.id());
            for name in boot.known_names() {
                println!("  {name}");
            }
            if boot.reports_unknown() {
                println!("  ktest::* (the kernel names its tests as it runs them)");
            }
        }
        return Ok(());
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

    let jobs = options
        .jobs
        .or(options.profile.then_some(1))
        .or_else(|| thread::available_parallelism().ok().map(|n| n.get()))
        .unwrap_or(1)
        .clamp(1, boots.len());
    println!("\nrunning {} boots, {jobs} at a time", boots.len());
    for (target, accel) in &targets {
        println!("{} CPUs: {}", target.as_str(), accel.as_str());
    }
    let queue = Mutex::new(boots.iter().collect::<VecDeque<&Boot>>());
    let (tx, rx) = mpsc::channel();
    let mut entries = Vec::new();
    thread::scope(|scope| {
        for _ in 0..jobs {
            let tx = tx.clone();
            let (queue, logs, runs, profiles) = (&queue, &logs, &runs, &profiles);
            scope.spawn(move || loop {
                let next = queue.lock().unwrap().pop_front();
                let Some(boot) = next else { break };
                let log = logs.join(format!("{}.log", boot.id()));
                let report = boot::run(boot, &runs.join(boot.id()), &log);
                let _ = fs::remove_dir_all(runs.join(boot.id()));
                let taken = options.profile.then(|| profile::take(boot, &log, profiles));
                let _ = tx.send((boot, log, report, taken));
            });
        }
        drop(tx);
        for (boot, log, report, taken) in rx {
            let boot_name = boot.name();
            for raw in report.results {
                let shown = raw.name == boot_name || matches_any(&raw.name, &options.filters);
                if !shown {
                    continue;
                }
                let outcome = expected_failures.outcome(boot.kernel, boot.target, &raw);
                let tail = (raw.name == boot_name && outcome == Outcome::Fail)
                    .then(|| report.tail.clone())
                    .flatten();
                let entry = Entry {
                    kernel: boot.kernel,
                    target: boot.target,
                    cpus: boot.cpus,
                    raw,
                    outcome,
                    log: log.clone(),
                    tail,
                };
                println!("{}", report::line(&entry));
                entries.push(entry);
            }
            match taken {
                Some(Ok(profiles)) => profiles.iter().for_each(|shown| println!("\n{shown}")),
                Some(Err(why)) => eprintln!("no profile of {}: {why}", boot.id()),
                None => {}
            }
        }
    });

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
    let failed = entries.iter().filter(|e| e.outcome.failed()).count();
    if failed > 0 {
        return Err(format!("{failed} test(s) failed"));
    }
    let unmatched: Vec<&str> = options
        .filters
        .iter()
        .map(String::as_str)
        .filter(|filter| !entries.iter().any(|e| matches(&e.raw.name, filter)))
        .collect();
    if !unmatched.is_empty() {
        return Err(format!("no tests matched: {}", unmatched.join(", ")));
    }
    Ok(())
}

/// The boots a filter can reach: those holding a known name it matches,
/// and those whose tests only the guest names when a filter matches no
/// known name at all.
fn select<'a>(boots: Vec<Boot<'a>>, filters: &[String]) -> Vec<Boot<'a>> {
    // A boot that runs on request needs a filter that names its image.
    let boots: Vec<Boot> = boots
        .into_iter()
        .filter(|boot| match boot.kind {
            BootKind::Image(image) if image.on_request() => filters
                .iter()
                .any(|filter| filter.split("::").any(|part| part == image.as_str())),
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

/// Tests that run only together: what the host does, and the guest's end of
/// it.
const PAIRS: [[&str; 2]; 2] = [
    [net::HOSTFWD_TEST, "net::hostfwd"],
    ["console::console_input", "ktest::console::echo"],
];

/// Has `boot` run only the tests the filters name. It runs all of them when a
/// filter names the boot itself, or nothing but the host's checks of what the
/// tests leave.
fn narrow(boot: &mut Boot, filters: &[String]) {
    let BootKind::Image(image) = boot.kind else {
        return;
    };
    let names_test = boot
        .known_names()
        .filter(|name| !image.host_checks().contains(&name.as_str()))
        .any(|name| matches_any(&name, filters));
    if filters.is_empty()
        || matches_any(&boot.name(), filters)
        || !(names_test || boot.reports_unknown())
    {
        return;
    }
    boot.only = filters.to_vec();
    for pair in PAIRS {
        if pair.iter().any(|name| matches_any(name, filters)) {
            boot.only.extend(pair.map(str::to_string));
        }
    }
    if image == Image::Net {
        // It leases the address the others use.
        boot.only.push(format!("net::{}", net::FIRST_TEST));
    }
    let only = &boot.only;
    boot.expected.retain(|name| matches_any(name, only));
    boot.scripts
        .retain(|script| matches_any(&script.name, only));
}

fn matches_any(name: &str, filters: &[String]) -> bool {
    filters.is_empty() || filters.iter().any(|filter| matches(name, filter))
}

/// Whether the `::` segments of `filter` appear in a row in `name`.
fn matches(name: &str, filter: &str) -> bool {
    let name: Vec<&str> = name.split("::").collect();
    let filter: Vec<&str> = filter.split("::").collect();
    name.windows(filter.len()).any(|window| window == filter)
}

#[cfg(test)]
mod tests {
    use super::matches;

    #[test]
    fn filters_match_whole_segments_in_a_row() {
        assert!(matches("ktest::mm::heap_churn", "mm"));
        assert!(matches("ktest::mm::heap_churn", "ktest::mm"));
        assert!(matches("ktest::mm::heap_churn", "mm::heap_churn"));
        assert!(!matches("ktest::user_mm::fork", "mm"));
        assert!(!matches("ktest::mm::heap_churn", "ktest::heap_churn"));
    }
}
