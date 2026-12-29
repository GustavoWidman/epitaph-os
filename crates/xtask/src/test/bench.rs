//! `cargo xtask bench`: the timings that tests print, taken on several
//! kernels in turn, round after round, and set side by side.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use clap::Args;

use super::catalog::{self, Boot, BootKind, Image, Kernel, Variant};
use super::layouts::Inputs;
use super::report::{json_string, Status};
use super::{boot, build, narrow, select, KernelChoice};
use crate::commands::{build::Flavor, DiskDevice};
use crate::platform::{Accel, AccelChoice, Target};
use crate::utils::workspace_root;

/// How many CPUs the machines of the catalog have that `--cpus` changes.
const CATALOG_CPUS: u32 = 4;

const JOURNAL_SIDES: [&str; 4] = [
    "linux-systemd",
    "epitaph-init",
    "linux-init",
    "epitaph-systemd",
];

#[derive(Args)]
pub(crate) struct Options {
    /// The tests that print timings, named as `cargo xtask test` takes them.
    #[arg(required = true)]
    filters: Vec<String>,
    /// The architecture; by default the host's own, whose timings alone say
    /// something about a kernel.
    #[arg(long)]
    arch: Option<Target>,
    /// Attach the benchmark data disk to this controller.
    #[arg(long)]
    disk: Option<DiskDevice>,
    #[arg(long, value_enum, default_value = "both")]
    kernel: KernelChoice,
    /// Time another Epitaph kernel as well, with the same programs: its ELF
    /// file and a name for it, such as `old=kernel.elf`. `cargo xtask test`
    /// leaves the kernel of a checkout in `build/<arch>/test`. With
    /// `--layouts` it is the checkout, such as `old=../main`.
    #[arg(long, value_parser = parse_other)]
    against: Vec<(String, PathBuf)>,
    /// Link each kernel this many times with its functions and data in other
    /// orders, and compare the kernels over all of them. Some code gets
    /// slower or faster by where it lies alone.
    #[arg(long, value_parser = clap::value_parser!(u32).range(2..), requires = "against")]
    layouts: Option<u32>,
    /// How many times each kernel boots. Defaults to five, or three for Cairn.
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
    rounds: Option<u32>,
    /// The CPUs of the machines.
    #[arg(long, default_value_t = CATALOG_CPUS, value_parser = clap::value_parser!(u32).range(1..))]
    cpus: u32,
    /// Add this to Linux's command line, such as `mitigations=off`.
    #[arg(long)]
    linux_options: Option<String>,
    /// Write every value to this file as JSON.
    #[arg(long)]
    json: Option<PathBuf>,
}

fn journal_metrics(side: &str) -> Vec<(String, &'static str)> {
    let mut metrics = vec![("restart.pss".into(), "KiB")];
    for part in ["send", "total", "drain"] {
        metrics.push((format!("volatile.native1.{part}"), "ns"));
        for profile in ["plain", "default"] {
            for case in [
                "native1", "native4", "stdout1", "stdout4", "syslog1", "syslog4", "binary1",
                "burst1", "crit1", "rotate1", "follow1",
            ] {
                metrics.push((format!("{profile}.{case}.{part}"), "ns"));
            }
        }
    }
    for profile in ["plain", "default"] {
        for role in ["pid1", "journal", "combined"] {
            metrics.push((format!("{profile}.idle.{role}"), "cpu-ms/s"));
        }
        for load in ["idle", "busy"] {
            for action in ["start", "stop"] {
                for p in [50, 99] {
                    metrics.push((format!("{profile}.{load}.{action}.p{p}"), "ns"));
                }
            }
        }
    }
    let mut workloads = Vec::new();
    for profile in ["plain", "default"] {
        workloads.extend(["idle", "busy"].map(|load| format!("{profile}.{load}")));
    }
    workloads.extend(
        metrics
            .iter()
            .filter_map(|(name, _)| name.strip_suffix(".send"))
            .map(str::to_owned),
    );
    for label in workloads {
        for part in [
            "rotations",
            "stalls",
            "stall_ns",
            "spare_hits",
            "spare_misses",
            "archive_joins",
            "join_ns",
        ] {
            if side.ends_with("-systemd") && !matches!(part, "rotations" | "stalls" | "stall_ns") {
                continue;
            }
            let unit = if part.ends_with("_ns") {
                "wait-ns"
            } else {
                "events"
            };
            metrics.push((format!("{label}.{part}"), unit));
        }
    }
    metrics
}

fn parse_other(text: &str) -> Result<(String, PathBuf), String> {
    match text.split_once('=') {
        Some((name, path)) if !name.is_empty() => Ok((name.to_string(), path.into())),
        _ => Err("expected <name>=<kernel.elf>".to_string()),
    }
}

pub(crate) fn run(mut options: Options) -> Result<(), String> {
    let target = match options.arch {
        Some(target) => target,
        None => [Target::X86_64, Target::Aarch64]
            .into_iter()
            .find(|&target| Accel::native(target).is_some())
            .ok_or("this host runs no machine on its own CPUs; name an --arch to emulate")?,
    };
    let accel = AccelChoice::Auto.of(target)?;
    if options.layouts.is_some() && !matches!(options.kernel.kernels()[..], [Kernel::Epitaph]) {
        return Err("--layouts compares Epitaph kernels and requires --kernel epitaph".into());
    }
    if options.filters == ["cairn"] {
        if options.disk.is_some()
            || !options.against.is_empty()
            || options.json.is_some()
            || options.linux_options.is_some()
            || options.kernel.kernels().len() != 2
        {
            return Err("bench cairn accepts --arch, --cpus and --rounds".into());
        }
        return super::cairn::run(target, accel, options.cpus, options.rounds.unwrap_or(3));
    }
    let rounds = options.rounds.unwrap_or(5);
    let scripts = catalog::scripts(Flavor::Release)?;
    let mut suites = catalog::Suites::for_filters(&mut options.filters)?;
    let journal = options.filters.iter().any(|f| f.ends_with("journal_bench"));
    let fences = options.filters == ["nixos::journal_fences"];
    if fences {
        suites.nixos.push(catalog::UserTest::Script(
            "journal_fences".into(),
            workspace_root().join("tests/journal/fences.sh"),
        ));
    }
    if journal {
        let pair = ["nixos::journal_bench", "nixos-systemd::journal_bench"];
        if options.filters.len() != pair.len()
            || !pair.iter().all(|f| options.filters.iter().any(|s| s == f))
            || options.kernel.kernels().len() != 2
            || options.disk.is_some()
            || !options.against.is_empty()
            || options.linux_options.is_some()
        {
            return Err(format!(
                "bench {} requires both kernels and the default disk and Linux options",
                pair.join(" ")
            ));
        }
        suites.nixos.push(catalog::UserTest::Script(
            "journal_bench".into(),
            workspace_root().join("tests/journal/bench.sh"),
        ));
    }
    // This workload only exists in an explicit benchmark run.
    let translator = options
        .filters
        .iter()
        .any(|f| f == "user::translator_bench");
    if translator {
        suites.user.push(catalog::UserTest::Script(
            "translator_bench".into(),
            workspace_root().join("tests/translate/bench.sh"),
        ));
    }
    let mut kernels = options.kernel.kernels();
    if !options.against.is_empty() && !kernels.contains(&Kernel::Epitaph) {
        // Its images are the ones the others are like.
        kernels.push(Kernel::Epitaph);
    }
    let mut all = catalog::boots(&[(target, accel)], &kernels, &scripts, &suites);
    all.retain(|boot| boot.cpus == CATALOG_CPUS && matches!(boot.kind, BootKind::Image(_)));
    if let Some(disk) = options.disk {
        all.retain(|boot| boot.disk == DiskDevice::VirtioBlk && boot.uses_disk());
        all.iter_mut().for_each(|boot| boot.disk = disk);
    }
    let mut boots = select(all, &options.filters);
    for boot in &mut boots {
        narrow(boot, &options.filters);
        boot.cpus = options.cpus;
        if translator {
            // The packages of both architectures, once as the archive and
            // once unpacked, and what the workloads read and write.
            boot.variant.memory = Some("5G");
        }
    }
    if boots.is_empty() {
        return Err(format!(
            "no tests matched filters: {}",
            options.filters.join(", ")
        ));
    }
    build::build(&boots, &suites, Flavor::Release)?;
    let layouts = match options.layouts {
        Some(layouts) => link_layouts(target, &options.against, layouts)?,
        None => Vec::new(),
    };

    let mut sides: Vec<(String, Boot)> = Vec::new();
    for boot in &boots {
        let mut add = |name: &str, variant| {
            let boot = Boot {
                variant: Variant {
                    memory_is_ready: true,
                    memory: boot.variant.memory,
                    ..variant
                },
                ..boot.clone()
            };
            let label = if journal {
                let manager = if boot.kind == BootKind::Image(Image::NixosSystemd) {
                    "systemd"
                } else {
                    "init"
                };
                format!("{name}-{manager}")
            } else {
                name.to_string()
            };
            sides.push((label, boot));
        };
        match boot.kernel {
            Kernel::Linux => add(
                Kernel::Linux.as_str(),
                Variant {
                    options: options.linux_options.clone(),
                    ..Variant::default()
                },
            ),
            Kernel::Epitaph => {
                let others = match options.layouts {
                    Some(_) => &layouts,
                    None => &options.against,
                };
                for (name, kernel) in others {
                    let image = Some(build::image_with_kernel(boot, kernel, name)?);
                    add(
                        name,
                        Variant {
                            image,
                            ..Variant::default()
                        },
                    );
                }
                if options.layouts.is_none() && options.kernel.kernels().contains(&Kernel::Epitaph)
                {
                    add(Kernel::Epitaph.as_str(), Variant::default());
                }
            }
        }
    }

    if journal {
        sides.sort_by_key(|(name, _)| JOURNAL_SIDES.iter().position(|s| s == name));
        if !sides
            .iter()
            .map(|(name, _)| name.as_str())
            .eq(JOURNAL_SIDES)
        {
            return Err("journal benchmark needs one boot per kernel and manager".into());
        }
    }
    let build = workspace_root().join("build");
    let (logs, runs) = (build.join("bench-logs"), build.join("bench-runs"));
    for dir in [&logs, &runs] {
        let _ = fs::remove_dir_all(dir);
        fs::create_dir_all(dir)
            .map_err(|err| format!("failed to create {}: {err}", dir.display()))?;
    }
    println!(
        "\n{} rounds of {} machines with {} CPUs each, one at a time",
        rounds,
        sides.len(),
        options.cpus
    );
    println!("{} CPUs: {}", target.as_str(), accel.as_str());
    let mut table = Table::default();
    let mut failed = 0;
    for round in 0..rounds as usize {
        // Each goes first in turn, so that what drifts favors nobody.
        for at in 0..sides.len() {
            let (name, boot) = &sides[(round + at) % sides.len()];
            let log = logs.join(format!("{name}-{}-{round}.log", boot.id()));
            let mut boot = boot.clone();
            if journal || fences {
                let volume = runs.join("journal.img");
                crate::disk::journal_volume(&volume)?;
                boot.variant.journal = Some(volume);
            }
            failed += time(name, &boot, &runs.join(name), &log, &mut table);
            if (journal || fences || translator) && failed > 0 {
                return Err(format!("the benchmark failed, see {}", log.display()));
            }
        }
        if journal {
            table.check_journal(round + 1)?;
        }
        println!("round {} of {} done", round + 1, rounds);
    }
    let _ = fs::remove_dir_all(&runs);
    match options.layouts {
        Some(layouts) => println!("\n{}", table.text_of_layouts(layouts)),
        None => println!("\n{}", table.text()),
    }
    if journal {
        for row in &table.rows {
            if let Some(pass) = row.journal_idle() {
                let verdict = if pass { "pass" } else { "miss" };
                println!(
                    "{} {verdict} (epitaph-init vs linux-systemd + 10 cpu-ms/s)",
                    row.name
                );
            }
        }
    }
    if let Some(path) = &options.json {
        fs::write(path, table.json())
            .map_err(|err| format!("failed to write {}: {err}", path.display()))?;
    }
    match failed {
        0 => Ok(()),
        _ => Err(format!("{failed} test(s) failed; see {}", logs.display())),
    }
}

/// Links the kernel of each checkout in `against` and of this one in the order
/// of every seed, and returns the files. Those of one seed follow each other,
/// so that the kernels take turns.
fn link_layouts(
    target: Target,
    against: &[(String, PathBuf)],
    layouts: u32,
) -> Result<Vec<(String, PathBuf)>, String> {
    let this = (Kernel::Epitaph.as_str().to_string(), workspace_root());
    let mut kernels = Vec::new();
    for (name, root) in against.iter().chain([&this]) {
        kernels.push((name, Inputs::of(root, target)?));
    }
    let dir = workspace_root().join("target").join("layouts");
    fs::create_dir_all(&dir).map_err(|err| format!("failed to create {}: {err}", dir.display()))?;
    let mut files = Vec::new();
    for seed in 1..=layouts {
        for (name, inputs) in &kernels {
            let name = of_layout(name, seed);
            let file = dir.join(format!("{name}.elf"));
            inputs.link(seed, &file)?;
            files.push((name, file));
        }
    }
    Ok(files)
}

/// The name of `kernel` in the order of `seed`.
fn of_layout(kernel: &str, seed: u32) -> String {
    format!("{kernel}.{seed}")
}

/// Boots `boot` once, adds what it prints to `table` under `name` and returns
/// how many of its tests failed.
fn time(name: &str, boot: &Boot, work_dir: &Path, log: &Path, table: &mut Table) -> usize {
    let report = boot::run(boot, work_dir, log);
    let _ = fs::remove_dir_all(work_dir);
    if boot.variant.journal.is_some()
        && (report.interrupted
            || report.results.is_empty()
            || report.results.iter().any(|r| r.status != Status::Pass))
    {
        return 1;
    }
    let output = fs::read(log).unwrap_or_default();
    for (timing, value, unit) in String::from_utf8_lossy(&output).lines().filter_map(parse) {
        table.add(name, timing, value, unit);
    }
    let failed = report
        .results
        .iter()
        .filter(|raw| raw.status == Status::Fail);
    failed
        .inspect(|raw| {
            let reason = raw.reason.as_deref().unwrap_or("no reason given");
            println!("FAIL   {name} {}: {reason}", raw.name);
        })
        .count()
}

/// The name, value and unit of a line `bench <name> <value> <unit>`.
fn parse(line: &str) -> Option<(&str, f64, &str)> {
    let mut words = line.trim().strip_prefix("bench ")?.split_whitespace();
    let (name, value, unit) = (words.next()?, words.next()?, words.next()?);
    match words.next() {
        None => Some((name, value.parse().ok()?, unit)),
        Some(_) => None,
    }
}

/// Whether less of `unit` is better: times and sizes, and not rates or
/// factors.
fn less_is_better(unit: &str) -> bool {
    !unit.contains("/s") && unit != "x"
}

fn median(values: &[f64]) -> f64 {
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let middle = sorted.len() / 2;
    match sorted.len() % 2 {
        0 => (sorted[middle - 1] + sorted[middle]) / 2.0,
        _ => sorted[middle],
    }
}

fn mean(values: &[f64]) -> f64 {
    values.iter().sum::<f64>() / values.len() as f64
}

/// The standard error of the mean of `values`.
fn standard_error(values: &[f64]) -> f64 {
    let (mean, count) = (mean(values), values.len() as f64);
    let squares: f64 = values.iter().map(|value| (value - mean).powi(2)).sum();
    (squares / (count - 1.0).max(1.0) / count).sqrt()
}

fn range(values: &[f64]) -> (f64, f64) {
    let least = values.iter().copied().fold(f64::INFINITY, f64::min);
    let most = values.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    (least, most)
}

#[derive(Default)]
struct Row {
    name: String,
    unit: String,
    /// What each side got, by its name.
    values: BTreeMap<String, Vec<f64>>,
}

impl Row {
    // One extra USER_HZ tick per process over two seconds. A ratio is
    // meaningless when the reference sleeps for the entire window.
    fn journal_idle(&self) -> Option<bool> {
        if self.unit != "cpu-ms/s" || !self.name.ends_with(".combined") {
            return None;
        }
        let reference = median(self.values.get("linux-systemd")?);
        Some(median(self.values.get("epitaph-init")?) <= reference + 10.0)
    }

    /// How many times as good as `first` is `other`, by their medians.
    fn gain(&self, first: &str, other: &str) -> Option<f64> {
        if matches!(self.unit.as_str(), "events" | "wait-ns" | "cpu-ms/s") {
            return None;
        }
        let middle = |side| self.values.get(side).map(|values| median(values));
        let (first, other) = (middle(first)?, middle(other)?);
        let gain = match less_is_better(&self.unit) {
            true => first / other,
            false => other / first,
        };
        (gain.is_finite() && gain > 0.0).then_some(gain)
    }
}

/// Every timing, in the order they were first printed.
#[derive(Default)]
struct Table {
    sides: Vec<String>,
    rows: Vec<Row>,
}

impl Table {
    fn add(&mut self, side: &str, name: &str, value: f64, unit: &str) {
        if !self.sides.iter().any(|known| known == side) {
            self.sides.push(side.to_string());
        }
        let at = self.rows.iter().position(|row| row.name == name);
        let at = at.unwrap_or_else(|| {
            self.rows.push(Row {
                name: name.to_string(),
                unit: unit.to_string(),
                ..Row::default()
            });
            self.rows.len() - 1
        });
        let values = self.rows[at].values.entry(side.to_string()).or_default();
        values.push(value);
    }

    // Check after every round. One duplicate cannot mask a later missing sample.
    fn check_journal(&self, rounds: usize) -> Result<(), String> {
        if self.sides != JOURNAL_SIDES {
            return Err("missing or pooled journal benchmark sides".into());
        }
        for side in JOURNAL_SIDES {
            for (name, unit) in journal_metrics(side) {
                let Some(row) = self.rows.iter().find(|r| r.name == name && r.unit == unit) else {
                    return Err(format!("missing journal benchmark metric {name} ({unit})"));
                };
                let counter = matches!(unit, "events" | "wait-ns" | "cpu-ms/s");
                let values = row.values.get(side).map(Vec::as_slice).unwrap_or_default();
                if values.len() != rounds
                    || values
                        .iter()
                        .any(|v| !v.is_finite() || *v < 0. || (!counter && *v == 0.))
                {
                    return Err(format!(
                        "invalid sample for {side} {} in round {rounds}",
                        row.name
                    ));
                }
            }
        }
        Ok(())
    }

    /// The median and the range of each timing on each side, how many times
    /// as good it is as on the first one, and the geometric mean of that.
    fn text(&self) -> String {
        let Some((first, others)) = self.sides.split_first() else {
            return "no test printed a timing".to_string();
        };
        let width = |words: &mut dyn Iterator<Item = usize>| words.max().unwrap_or(0);
        let names = width(&mut self.rows.iter().map(|row| row.name.len())).max(5);
        let units = width(&mut self.rows.iter().map(|row| row.unit.len()));
        let mut text = format!("{:names$} {:units$}", "", "");
        for side in &self.sides {
            let _ = write!(text, "  {side:>32}");
            if side != first {
                let _ = write!(text, " {:>7}", "gain");
            }
        }
        for row in &self.rows {
            let _ = write!(text, "\n{:names$} {:units$}", row.name, row.unit);
            for side in &self.sides {
                let Some(values) = row.values.get(side) else {
                    let _ = write!(text, "  {:>32}", "-");
                    if side != first {
                        let _ = write!(text, " {:>7}", "-");
                    }
                    continue;
                };
                let (least, most) = range(values);
                let range = format!("({least:.1}..{most:.1})");
                let _ = write!(text, "  {:>12.1} {range:>19}", median(values));
                if side != first {
                    let gain = row.gain(first, side);
                    let gain = gain.map_or("-".to_string(), |gain| format!("{gain:.2}x"));
                    let _ = write!(text, " {gain:>7}");
                }
            }
        }
        for other in others {
            let gains = self.rows.iter().filter_map(|row| row.gain(first, other));
            let gains: Vec<f64> = gains.collect();
            let mean = gains.iter().map(|gain| gain.ln()).sum::<f64>() / gains.len() as f64;
            let _ = write!(
                text,
                "\n{other} is {:.3} times as good as {first}, the geometric mean of {} timings",
                mean.exp(),
                gains.len()
            );
        }
        text
    }

    /// The first kernel's median of each timing over its layouts, and how much
    /// more the others take, in percent of it: the mean over the layouts, how
    /// far that may be off, and the range.
    fn text_of_layouts(&self, layouts: u32) -> String {
        let mut kernels: Vec<&str> = Vec::new();
        for side in &self.sides {
            let kernel = side
                .rsplit_once('.')
                .map_or(&side[..], |(kernel, _)| kernel);
            if !kernels.contains(&kernel) {
                kernels.push(kernel);
            }
        }
        let Some((first, others)) = kernels.split_first() else {
            return "no test printed a timing".to_string();
        };
        let names = self.rows.iter().map(|row| row.name.len()).max();
        let units = self.rows.iter().map(|row| row.unit.len()).max();
        let (names, units) = (names.unwrap_or(0), units.unwrap_or(0));
        let mut text = format!(
            "{layouts} layouts of each kernel\n{:names$} {:units$}",
            "", ""
        );
        let _ = write!(text, "  {first:>32}");
        for other in others {
            let _ = write!(text, "  {other:>32}");
        }
        for row in &self.rows {
            let _ = write!(text, "\n{:names$} {:units$}", row.name, row.unit);
            let of = |kernel| -> Vec<Option<f64>> {
                (1..=layouts)
                    .map(|seed| Some(median(row.values.get(&of_layout(kernel, seed))?)))
                    .collect()
            };
            let base = of(first);
            let known: Vec<f64> = base.iter().copied().flatten().collect();
            let cell = match known.is_empty() {
                true => "-".to_string(),
                false => {
                    let (least, most) = range(&known);
                    format!("{:.1} ({least:.1}..{most:.1})", mean(&known))
                }
            };
            let _ = write!(text, "  {cell:>32}");
            for other in others {
                let pairs = base.iter().zip(of(other));
                let more: Vec<f64> = pairs
                    .filter_map(|(base, other)| Some((other? / (*base)? - 1.0) * 100.0))
                    .filter(|more| more.is_finite())
                    .collect();
                let cell = match more.is_empty() {
                    true => "-".to_string(),
                    false => {
                        let (least, most) = range(&more);
                        format!(
                            "{:+.1}% \u{b1}{:.1} ({least:+.1}..{most:+.1})",
                            mean(&more),
                            standard_error(&more)
                        )
                    }
                };
                let _ = write!(text, "  {cell:>32}");
            }
        }
        text
    }

    fn json(&self) -> String {
        let rows: Vec<String> = self
            .rows
            .iter()
            .map(|row| {
                let values: Vec<String> = row
                    .values
                    .iter()
                    .map(|(side, values)| format!("{}: {values:?}", json_string(side)))
                    .collect();
                format!(
                    "  {{\"name\": {}, \"unit\": {}, \"values\": {{{}}}}}",
                    json_string(&row.name),
                    json_string(&row.unit),
                    values.join(", ")
                )
            })
            .collect();
        format!("[\n{}\n]\n", rows.join(",\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::{median, parse, parse_other, Table};

    #[test]
    fn journal_rounds_require_distinct_complete_pairs() {
        let mut table = Table::default();
        for side in super::JOURNAL_SIDES {
            assert!(table.check_journal(1).is_err());
            for (name, unit) in super::journal_metrics(side) {
                let value = if matches!(unit, "events" | "wait-ns" | "cpu-ms/s") {
                    0.
                } else {
                    10.
                };
                table.add(side, &name, value, unit);
            }
        }
        table.check_journal(1).unwrap();
        let row = table
            .rows
            .iter_mut()
            .find(|r| r.name == "default.binary1.join_ns")
            .unwrap();
        assert_eq!(row.values.len(), 2);
        row.values.remove("epitaph-init");
        assert!(table.check_journal(1).is_err());
        table.add("epitaph-init", "default.binary1.join_ns", 0., "wait-ns");
        table.check_journal(1).unwrap();
        assert!(table.check_journal(2).is_err());
        let sides = std::mem::replace(&mut table.sides, vec!["linux".into(), "epitaph".into()]);
        assert!(table.check_journal(1).is_err());
        table.sides = sides;
        table.add("linux-systemd", "default.native1.total", 10., "ns");
        assert!(table.check_journal(1).is_err());
    }

    #[test]
    fn idle_cpu_uses_an_absolute_margin_even_when_the_reference_sleeps() {
        let mut table = Table::default();
        for (side, value) in [("linux-systemd", 0.), ("epitaph-init", 10.)] {
            table.add(side, "plain.idle.combined", value, "cpu-ms/s");
        }
        let row = &mut table.rows[0];
        assert_eq!(row.journal_idle(), Some(true));
        assert_eq!(row.gain("linux-systemd", "epitaph-init"), None);
        row.values
            .insert("epitaph-init".into(), vec![0., 950., 990.]);
        assert_eq!(row.journal_idle(), Some(false));
    }

    #[test]
    fn lines_of_timings_are_found() {
        assert_eq!(parse("bench pipe 1.5 us\r"), Some(("pipe", 1.5, "us")));
        assert_eq!(parse("bench pipe fast us"), None);
        assert_eq!(parse("bench the kernel for a while"), None);
        assert_eq!(parse("the bench pipe 1.5 us"), None);
    }

    #[test]
    fn a_kernel_needs_a_name() {
        assert!(parse_other("old=build/kernel.elf").is_ok());
        assert!(parse_other("build/kernel.elf").is_err());
        assert!(parse_other("=kernel.elf").is_err());
    }

    #[test]
    fn the_median_is_in_the_middle() {
        assert_eq!(median(&[3.0, 1.0, 2.0]), 2.0);
        assert_eq!(median(&[4.0, 1.0, 2.0, 3.0]), 2.5);
    }

    #[test]
    fn a_gain_is_one_whichever_way_the_unit_goes() {
        let mut table = Table::default();
        for (side, time, rate) in [("linux", 8.0, 10.0), ("epitaph", 4.0, 5.0)] {
            table.add(side, "wake", time, "us");
            table.add(side, "copy", rate, "MiB/s");
            table.add(side, "copy", rate, "MiB/s");
        }
        let gains: Vec<_> = table
            .rows
            .iter()
            .map(|row| row.gain("linux", "epitaph"))
            .collect();
        assert_eq!(gains, [Some(2.0), Some(0.5)]);
        let text = table.text();
        assert!(
            text.ends_with(
                "epitaph is 1.000 times as good as linux, the geometric mean of 2 timings"
            ),
            "{text}"
        );
        assert!(table.json().contains("\"linux\": [10.0, 10.0]"));
    }

    #[test]
    fn kernels_are_compared_over_their_layouts() {
        let mut table = Table::default();
        for (side, time) in [
            ("old.1", 100.0),
            ("new.1", 110.0),
            ("old.2", 200.0),
            ("new.2", 180.0),
            ("old.3", 100.0),
            ("new.3", 103.0),
        ] {
            table.add(side, "fork", time, "ns");
        }
        table.add("old.1", "exit", 5.0, "ns");
        let text = table.text_of_layouts(3);
        let rows: Vec<String> = text
            .lines()
            .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
            .collect();
        assert_eq!(
            rows,
            [
                "3 layouts of each kernel",
                "old new",
                "fork ns 133.3 (100.0..200.0) +1.0% \u{b1}5.9 (-10.0..+10.0)",
                "exit ns 5.0 (5.0..5.0) -",
            ]
        );
    }
}
