//! Soak mode for `cargo xtask test`: repeats selected tests across fresh boots
//! (for a round count or a wall-clock duration), optionally rotating CPU counts,
//! archives everything needed to debug each failure under `build/<arch>/soak/`,
//! and prints a grouped summary on completion or Ctrl-C.

use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::boot;
use super::build;
use super::catalog::{Boot, BootKind, Kernel, Suites};
use super::report::{self, Entry, ExpectedFailures, Outcome};
use super::{judge, matches, Options};
use crate::commands::build::Flavor;
use crate::commands::DEFAULT_CPUS;
use crate::platform::{Accel, Target};
use crate::stop::STOPPED;
use crate::utils::{build_dir, copy_file, workspace_root};

/// Candidate CPU counts for `--vary-smp`, filtered to at most the host's CPUs.
const VARY_SMP: [u32; 4] = [1, 2, 4, 8];

/// Number of symbolized backtrace frames included in a panic/exception signature.
const SIGNATURE_FRAMES: usize = 3;

/// Panic machinery frames skipped at the top of a symbolized panic backtrace so
/// the signature reflects the failing kernel call path.
const PANIC_PLUMBING: [&str; 7] = [
    "kernel::calls::Stop::",
    "kernel::calls::write",
    "kernel::panic",
    "__rustc::rust_begin_unwind",
    "core::panicking::",
    "alloc::panicking::",
    "rust_begin_unwind",
];

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

/// Whether the user requested an early stop (Ctrl-C / SIGTERM) during a soak.
pub(super) fn interrupted() -> bool {
    INTERRUPTED.load(Ordering::Relaxed)
}

extern "C" fn handle_interrupt(_signal: libc::c_int) {
    if INTERRUPTED.swap(true, Ordering::SeqCst) {
        // Second signal terminates immediately.
        // SAFETY: `_exit` is async-signal-safe.
        unsafe { libc::_exit(130) };
    }
}

/// Installs SIGINT and SIGTERM handlers for the lifetime of a soak run and
/// restores the previous dispositions on drop.
struct InterruptGuard {
    prev_int: libc::sigaction,
    prev_term: libc::sigaction,
}

impl InterruptGuard {
    fn install() -> Self {
        INTERRUPTED.store(false, Ordering::SeqCst);
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = handle_interrupt as *const () as usize;
        action.sa_flags = 0;
        unsafe { libc::sigemptyset(&mut action.sa_mask) };
        let mut prev_int: libc::sigaction = unsafe { std::mem::zeroed() };
        let mut prev_term: libc::sigaction = unsafe { std::mem::zeroed() };
        // SAFETY: `action` points to an async-signal-safe handler with valid
        // `sigaction` structs for saving previous dispositions.
        unsafe {
            libc::sigaction(libc::SIGINT, &action, &mut prev_int);
            libc::sigaction(libc::SIGTERM, &action, &mut prev_term);
        }
        Self {
            prev_int,
            prev_term,
        }
    }
}

impl Drop for InterruptGuard {
    fn drop(&mut self) {
        // SAFETY: restores the dispositions saved by `install`.
        unsafe {
            libc::sigaction(libc::SIGINT, &self.prev_int, std::ptr::null_mut());
            libc::sigaction(libc::SIGTERM, &self.prev_term, std::ptr::null_mut());
        }
        INTERRUPTED.store(false, Ordering::SeqCst);
    }
}

/// Parses a positive human duration such as `30s`, `15m`, `8h`, `1d`, or `1h30m`.
pub(crate) fn parse_duration(text: &str) -> Result<Duration, String> {
    let bad = || format!("expected a positive duration such as 30s, 15m, 8h or 1h30m, got {text}");
    if text.is_empty() {
        return Err(bad());
    }
    let bytes = text.as_bytes();
    let mut index = 0;
    let mut total_secs: u64 = 0;
    let mut seen = [false; 4];
    while index < bytes.len() {
        let start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if index == start || index >= bytes.len() {
            return Err(bad());
        }
        let value: u64 = text[start..index].parse().map_err(|_| bad())?;
        let (slot, factor) = match bytes[index] {
            b's' => (0, 1u64),
            b'm' => (1, 60u64),
            b'h' => (2, 3_600u64),
            b'd' => (3, 86_400u64),
            _ => return Err(bad()),
        };
        if seen[slot] {
            return Err(bad());
        }
        seen[slot] = true;
        index += 1;
        let part = value.checked_mul(factor).ok_or_else(bad)?;
        total_secs = total_secs.checked_add(part).ok_or_else(bad)?;
    }
    if total_secs == 0 {
        return Err(bad());
    }
    Ok(Duration::from_secs(total_secs))
}

/// Formats a duration concisely for headers (e.g. `30m`, `1h30m`, `45s`).
pub(crate) fn format_duration(duration: Duration) -> String {
    let mut secs = duration.as_secs();
    if secs == 0 {
        return "0s".to_string();
    }
    let mut out = String::new();
    for (unit, factor) in [('d', 86_400), ('h', 3_600), ('m', 60), ('s', 1)] {
        let count = secs / factor;
        if count > 0 {
            let _ = write!(out, "{count}{unit}");
            secs %= factor;
        }
    }
    out
}

/// Fixed CPU rotation for `--vary-smp`, capped at the host's CPU count.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SmpSchedule {
    counts: Vec<u32>,
}

impl SmpSchedule {
    pub(crate) fn for_host(host_cpus: u32) -> Self {
        let cap = host_cpus.max(1);
        let counts: Vec<u32> = VARY_SMP.into_iter().filter(|&n| n <= cap).collect();
        Self {
            counts: if counts.is_empty() { vec![1] } else { counts },
        }
    }

    pub(crate) fn host() -> Self {
        let host_cpus = thread::available_parallelism()
            .map(|n| n.get() as u32)
            .unwrap_or(1);
        Self::for_host(host_cpus)
    }

    /// CPU count for 1-indexed `round`.
    pub(crate) fn cpus_for_round(&self, round: u64) -> u32 {
        let index = round.saturating_sub(1) as usize % self.counts.len();
        self.counts[index]
    }

    pub(crate) fn counts(&self) -> &[u32] {
        &self.counts
    }
}

/// Removes boots that differ only by CPU count, preferring `DEFAULT_CPUS`.
/// Used when soak mode controls the CPU count per round (`--vary-smp` or `--cpus`).
pub(crate) fn dedup_boots(boots: &mut Vec<Boot<'_>>) {
    let mut kept: Vec<Boot<'_>> = Vec::with_capacity(boots.len());
    for boot in boots.drain(..) {
        if let Some(existing) = kept
            .iter_mut()
            .find(|other| other.is_same_but_for_cpus(&boot))
        {
            if boot.cpus == DEFAULT_CPUS && existing.cpus != DEFAULT_CPUS {
                *existing = boot;
            }
        } else {
            kept.push(boot);
        }
    }
    *boots = kept;
}

/// Grouping key for a failure: a kernel panic/exception message plus its first
/// backtrace frames, or a test/hang failure message.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Signature {
    pub(crate) message: String,
    pub(crate) frames: Vec<String>,
}

/// Whether a test failure reason indicates the boot itself died while running
/// that test (panic, exception, hang, or abort), rather than a clean test fail.
fn is_boot_fatal_reason(reason: Option<&str>) -> bool {
    match reason {
        None => true,
        Some(reason) => {
            reason.starts_with("did not finish:")
                || reason.starts_with("suite aborted:")
                || reason.starts_with("panic:")
                || reason.starts_with("exception:")
                || reason.contains("Epitaph panic:")
                || reason.contains("Epitaph exception kind=")
                || reason.contains("Kernel panic - not syncing")
        }
    }
}

/// Classifies a failure into a grouping [`Signature`].
///
/// When `use_log_panic` is true (a boot-level failure or a test that died with
/// the boot), kernel panic/exception lines and their first backtrace frames are
/// extracted from `console_log` so repeats of the same panic site group
/// together.
pub(crate) fn classify_failure(
    console_log: &str,
    reason: Option<&str>,
    use_log_panic: bool,
) -> Signature {
    if use_log_panic {
        if let Some(sig) = extract_kernel_stop(console_log) {
            return sig;
        }
    }
    let message = reason
        .map(str::trim)
        .map(|text| text.strip_prefix("did not finish: ").unwrap_or(text))
        .filter(|text| !text.is_empty())
        .unwrap_or("unknown failure")
        .to_string();
    Signature {
        message,
        frames: Vec::new(),
    }
}

/// Extracts a panic, exception, or fatal kernel signature from `console_log`.
fn extract_kernel_stop(console_log: &str) -> Option<Signature> {
    let clean_line = |line: &str| line.trim_end_matches('\r').replace('\x1e', "");

    if let Some(message) = console_log.lines().find_map(|line| {
        let line = clean_line(line);
        let at = line.find("Epitaph panic: ")?;
        Some(line[at..].trim().to_string())
    }) {
        let frames = extract_stop_frames(console_log, true);
        return Some(Signature { message, frames });
    }

    if let Some(message) = console_log.lines().find_map(|line| {
        let line = clean_line(line);
        let at = line.find("Epitaph exception kind=")?;
        let token = line[at + "Epitaph exception ".len()..]
            .split_whitespace()
            .next()?;
        Some(format!("Epitaph exception {token}"))
    }) {
        let frames = extract_stop_frames(console_log, false);
        return Some(Signature { message, frames });
    }

    for marker in [
        "Kernel panic - not syncing",
        "Epitaph boot failed:",
        "Epitaph init failed:",
        "Epitaph init exited",
    ] {
        if let Some(message) = console_log.lines().find_map(|line| {
            let line = clean_line(line);
            let at = line.find(marker)?;
            Some(line[at..].trim().to_string())
        }) {
            return Some(Signature {
                message,
                frames: Vec::new(),
            });
        }
    }

    None
}

/// Extracts the first [`SIGNATURE_FRAMES`] backtrace frames from `console_log`,
/// preferring symbolized frames under `The kernel stopped in:` and falling back
/// to raw addresses on the `Epitaph stopped` line.
fn extract_stop_frames(console_log: &str, skip_panic_plumbing: bool) -> Vec<String> {
    if let Some(section) = find_stopped_section(console_log) {
        let all: Vec<String> = section
            .lines()
            .take_while(|line| line.starts_with("    "))
            .map(|line| line.trim().to_string())
            .filter(|line| !line.is_empty())
            .collect();
        if !all.is_empty() {
            if skip_panic_plumbing {
                let filtered: Vec<String> = all
                    .iter()
                    .skip_while(|frame| is_panic_plumbing(frame))
                    .take(SIGNATURE_FRAMES)
                    .cloned()
                    .collect();
                if !filtered.is_empty() {
                    return filtered;
                }
            }
            return all.into_iter().take(SIGNATURE_FRAMES).collect();
        }
    }

    // Fallback when symbols were not appended (e.g. unsymbolized log).
    if let Some(at) = console_log.find(STOPPED) {
        let line = console_log[at + STOPPED.len()..]
            .lines()
            .next()
            .unwrap_or_default()
            .trim_end_matches('\r');
        let (at_part, calls) = line.split_once(" in ").unwrap_or((line, ""));
        let mut frames = Vec::new();
        if let Some(addr) = at_part.trim().strip_prefix("at ") {
            if addr.starts_with("0x") {
                frames.push(addr.to_string());
            }
        }
        for addr in calls.split_whitespace() {
            if addr.starts_with("0x") {
                frames.push(addr.to_string());
                if frames.len() >= SIGNATURE_FRAMES {
                    break;
                }
            }
        }
        return frames;
    }

    Vec::new()
}

fn find_stopped_section(console_log: &str) -> Option<&str> {
    const HEADING: &str = "The kernel stopped in:\n";
    if let Some(rest) = console_log.strip_prefix(HEADING) {
        return Some(rest);
    }
    let needle = format!("\n{HEADING}");
    let at = console_log.rfind(&needle)?;
    Some(&console_log[at + needle.len()..])
}

fn is_panic_plumbing(frame: &str) -> bool {
    PANIC_PLUMBING
        .iter()
        .any(|prefix| frame.starts_with(prefix))
}

/// Selects the entries from a single boot that soak mode should record.
///
/// A test that died because the kernel panicked or hung already carries the
/// boot's failure, so `boot::<image>` is not double-counted alongside it, and
/// later tests marked `not run:` are excluded because they never ran.
/// Early-boot panics (before any test starts) and post-suite shutdown failures
/// are kept under `boot::<image>`.
fn select_boot_entries(boot_name: &str, entries: Vec<Entry>) -> Vec<Entry> {
    let mut boot_entry = None;
    let mut test_entries = Vec::new();
    for entry in entries {
        if entry.raw.name == boot_name {
            boot_entry = Some(entry);
        } else {
            test_entries.push(entry);
        }
    }
    if test_entries.is_empty() {
        return boot_entry.into_iter().collect();
    }
    let mut ran: Vec<Entry> = test_entries
        .into_iter()
        .filter(|entry| {
            !(entry.outcome == Outcome::Fail
                && entry
                    .raw
                    .reason
                    .as_deref()
                    .is_some_and(|reason| reason.starts_with("not run:")))
        })
        .collect();
    let boot_failure_explained = ran
        .iter()
        .any(|entry| entry.outcome.failed() && is_boot_fatal_reason(entry.raw.reason.as_deref()));
    if let Some(boot_entry) = boot_entry {
        if boot_entry.outcome.failed() && !boot_failure_explained {
            ran.push(boot_entry);
        }
    }
    ran
}

/// Aggregated statistics for one distinct failure signature under a test.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct FailureGroup {
    pub(crate) count: u64,
    pub(crate) cpus: BTreeMap<u32, u64>,
    pub(crate) sample_log: PathBuf,
}

/// Aggregated soak statistics for one `(kernel, target, test)`.
#[derive(Default, Debug)]
pub(crate) struct TestStats {
    pub(crate) rounds: u64,
    pub(crate) failed: u64,
    pub(crate) skipped: u64,
    pub(crate) failures: BTreeMap<Signature, FailureGroup>,
}

/// Full summary of a soak run across all tests and rounds.
#[derive(Default, Debug)]
pub(crate) struct SoakSummary {
    pub(crate) completed_rounds: u64,
    pub(crate) cpus_per_round: BTreeMap<u32, u64>,
    pub(crate) interrupted: bool,
    pub(crate) tests: BTreeMap<(Kernel, Target, String), TestStats>,
}

impl SoakSummary {
    pub(crate) fn record_round(&mut self, cpus: &[u32]) {
        self.completed_rounds += 1;
        for &count in cpus {
            *self.cpus_per_round.entry(count).or_default() += 1;
        }
    }

    pub(crate) fn record_pass(&mut self, kernel: Kernel, target: Target, name: &str) {
        let stats = self
            .tests
            .entry((kernel, target, name.to_string()))
            .or_default();
        stats.rounds += 1;
    }

    pub(crate) fn record_skip(&mut self, kernel: Kernel, target: Target, name: &str) {
        let stats = self
            .tests
            .entry((kernel, target, name.to_string()))
            .or_default();
        stats.rounds += 1;
        stats.skipped += 1;
    }

    pub(crate) fn record_failure(
        &mut self,
        kernel: Kernel,
        target: Target,
        name: &str,
        cpus: u32,
        signature: Signature,
        log: PathBuf,
    ) {
        let stats = self
            .tests
            .entry((kernel, target, name.to_string()))
            .or_default();
        stats.rounds += 1;
        stats.failed += 1;
        let group = stats
            .failures
            .entry(signature)
            .or_insert_with(|| FailureGroup {
                count: 0,
                cpus: BTreeMap::new(),
                sample_log: log,
            });
        group.count += 1;
        *group.cpus.entry(cpus).or_default() += 1;
    }

    pub(crate) fn total_failures(&self) -> u64 {
        self.tests.values().map(|stats| stats.failed).sum()
    }

    pub(crate) fn distinct_failures(&self) -> usize {
        self.tests.values().map(|stats| stats.failures.len()).sum()
    }

    pub(crate) fn render(&self, elapsed: Duration) -> String {
        let mut out = String::new();
        let status = if self.interrupted {
            "soak summary (interrupted)"
        } else {
            "soak summary"
        };
        let cpu_summary = format_cpu_counts(&self.cpus_per_round);
        let _ = write!(
            out,
            "\n{status}: {} round(s) in {:.1} s",
            self.completed_rounds,
            elapsed.as_secs_f64()
        );
        if !cpu_summary.is_empty() {
            let _ = write!(out, " (cpus: {cpu_summary})");
        }
        out.push('\n');

        let name_width = self
            .tests
            .keys()
            .map(|(_, _, name)| name.len())
            .max()
            .unwrap_or(4)
            .max(36);
        let _ = writeln!(
            out,
            "\n{:<7} {:<7} {:<name_width$} {:>8} {:>8} {:>8}",
            "kernel", "arch", "test", "rounds", "failed", "skipped"
        );
        for ((kernel, target, name), stats) in &self.tests {
            let _ = writeln!(
                out,
                "{:<7} {:<7} {:<name_width$} {:>8} {:>8} {:>8}",
                kernel.as_str(),
                target.as_str(),
                name,
                stats.rounds,
                stats.failed,
                stats.skipped,
            );
        }

        let distinct = self.distinct_failures();
        if distinct > 0 {
            out.push_str("\ndistinct failures:\n");
            for ((kernel, target, name), stats) in &self.tests {
                if stats.failures.is_empty() {
                    continue;
                }
                let mut groups: Vec<(&Signature, &FailureGroup)> = stats.failures.iter().collect();
                groups.sort_by(|a, b| b.1.count.cmp(&a.1.count).then_with(|| a.0.cmp(b.0)));
                for (signature, group) in groups {
                    let cpus = format_cpu_counts(&group.cpus);
                    let _ = writeln!(
                        out,
                        "  {:>4}x  {} {} {} ({cpus})",
                        group.count,
                        kernel.as_str(),
                        target.as_str(),
                        name
                    );
                    let _ = writeln!(out, "         {}", signature.message);
                    for frame in &signature.frames {
                        let _ = writeln!(out, "           {frame}");
                    }
                    let _ = writeln!(out, "         log: {}", report::relative(&group.sample_log));
                }
            }
        }

        let total_runs: u64 = self.tests.values().map(|s| s.rounds).sum();
        let total_failed = self.total_failures();
        let total_skipped: u64 = self.tests.values().map(|s| s.skipped).sum();
        let total_passed = total_runs.saturating_sub(total_failed + total_skipped);
        let _ = write!(
            out,
            "\n{} round(s), {total_passed} passed, {total_failed} failed, {total_skipped} skipped; {distinct} distinct failure(s)",
            self.completed_rounds
        );
        out
    }
}

fn format_cpu_counts(counts: &BTreeMap<u32, u64>) -> String {
    counts
        .iter()
        .map(|(cpus, n)| format!("smp{cpus}={n}"))
        .collect::<Vec<_>>()
        .join(", ")
}

struct FailureArchive<'a> {
    boot: &'a Boot<'a>,
    entry: &'a Entry,
    round: u64,
    seq: u64,
    flavor: Flavor,
    git_commit: &'a str,
    console_bytes: &'a [u8],
    signature: &'a Signature,
    now: SystemTime,
}

/// Saves everything needed to debug one failure into a dedicated directory
/// under `soak_dir`. Returns `(failure_dir, console_log_path)`.
fn save_failure(
    soak_dir: &Path,
    archive: &FailureArchive<'_>,
) -> Result<(PathBuf, PathBuf), String> {
    let (stamp, iso) = format_utc(archive.now);
    let safe_name = sanitize_name(&archive.entry.raw.name);
    let dir_name = format!(
        "{stamp}-r{:04}-f{:04}-smp{}-{safe_name}",
        archive.round, archive.seq, archive.boot.cpus
    );
    let dir = soak_dir.join(dir_name);
    fs::create_dir_all(&dir).map_err(|err| format!("failed to create {}: {err}", dir.display()))?;

    let console_path = dir.join("console.log");
    fs::write(&console_path, archive.console_bytes)
        .map_err(|err| format!("failed to write {}: {err}", console_path.display()))?;

    let mut copied_kernel = None;
    // An installed machine starts the kernels on its disk.
    let is_installed = matches!(archive.boot.kind, BootKind::Installed(_));
    if archive.boot.kernels().contains(&Kernel::Epitaph) && !is_installed {
        let source = build::kernel_path(archive.boot.target, archive.boot.kind);
        if source.exists() {
            let dest = dir.join("kernel.elf");
            copy_file(&source, &dest)?;
            copied_kernel = Some("kernel.elf");
        }
    }

    let mut info = String::new();
    let _ = writeln!(info, "test: {}", archive.entry.raw.name);
    let _ = writeln!(info, "boot: {}", archive.boot.name());
    let _ = writeln!(info, "round: {}", archive.round);
    let _ = writeln!(info, "kernel: {}", archive.boot.kernel.as_str());
    let _ = writeln!(info, "arch: {}", archive.boot.target.as_str());
    let _ = writeln!(info, "flavor: {}", archive.flavor.as_str());
    let _ = writeln!(info, "accel: {}", archive.boot.accel.as_str());
    let _ = writeln!(info, "cpus: {}", archive.boot.cpus);
    let _ = writeln!(info, "time: {iso}");
    let _ = writeln!(info, "git_commit: {}", archive.git_commit);
    if let Some(file) = copied_kernel {
        let _ = writeln!(info, "kernel_elf: {file}");
    }
    if let Some(reason) = &archive.entry.raw.reason {
        let _ = writeln!(info, "reason: {reason}");
    }
    let _ = writeln!(info, "signature: {}", archive.signature.message);
    if !archive.signature.frames.is_empty() {
        info.push_str("frames:\n");
        for frame in &archive.signature.frames {
            let _ = writeln!(info, "  {frame}");
        }
    }

    let info_path = dir.join("info.txt");
    fs::write(&info_path, info)
        .map_err(|err| format!("failed to write {}: {err}", info_path.display()))?;
    Ok((dir, console_path))
}

fn sanitize_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for part in name.split("::") {
        if !out.is_empty() {
            out.push('-');
        }
        for ch in part.chars() {
            if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.') {
                out.push(ch);
            } else {
                out.push('_');
            }
        }
    }
    if out.is_empty() {
        "test".to_string()
    } else {
        out
    }
}

/// Returns `(compact_filename_stamp, iso_8601_utc)` for `now`.
fn format_utc(now: SystemTime) -> (String, String) {
    let (year, month, day, hour, minute, second) = utc_components(now);
    (
        format!("{year:04}{month:02}{day:02}-{hour:02}{minute:02}{second:02}"),
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"),
    )
}

fn utc_components(now: SystemTime) -> (i64, u32, u32, u32, u32, u32) {
    let secs = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let days = (secs / 86_400) as i64;
    let rem = (secs % 86_400) as u32;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    (year, month as u32, day as u32, hour, minute, second)
}

fn git_revision() -> String {
    let root = workspace_root();
    let head = Command::new("git")
        .current_dir(&root)
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    let dirty = Command::new("git")
        .current_dir(&root)
        .args(["status", "--porcelain"])
        .output()
        .ok()
        .is_some_and(|out| out.status.success() && !out.stdout.is_empty());
    if dirty {
        format!("{head}-dirty")
    } else {
        head
    }
}

struct JsonRecord {
    round: u64,
    entry: Entry,
    saved_log: Option<PathBuf>,
}

fn write_soak_json(records: &[JsonRecord], path: &Path) -> Result<(), String> {
    let mut out = String::from("[\n");
    for (index, record) in records.iter().enumerate() {
        let entry = &record.entry;
        let duration = entry
            .raw
            .duration
            .map_or("null".to_string(), |d| d.as_millis().to_string());
        let reason = entry
            .raw
            .reason
            .as_deref()
            .map_or("null".to_string(), report::json_string);
        let log = record.saved_log.as_deref().map_or("null".to_string(), |p| {
            report::json_string(&report::relative(p))
        });
        let _ = write!(
            out,
            "  {{\"round\": {}, \"kernel\": {}, \"arch\": {}, \"cpus\": {}, \"name\": {}, \"outcome\": {}, \"duration_ms\": {duration}, \"reason\": {reason}, \"log\": {log}}}",
            record.round,
            report::json_string(entry.kernel.as_str()),
            report::json_string(entry.target.as_str()),
            entry.cpus,
            report::json_string(&entry.raw.name),
            report::json_string(&entry.outcome.as_str().to_lowercase()),
        );
        out.push_str(if index + 1 < records.len() {
            ",\n"
        } else {
            "\n"
        });
    }
    out.push_str("]\n");
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create {}: {err}", parent.display()))?;
    }
    fs::write(path, out).map_err(|err| format!("failed to write {}: {err}", path.display()))
}

fn round_tag(round: u64, repeat: Option<u64>, cpus: u32) -> String {
    match repeat {
        Some(total) => format!("[round {round}/{total}, smp{cpus}]"),
        None => format!("[round {round}, smp{cpus}]"),
    }
}

/// Takes the filters off `unmatched` that match one of the names a whole round
/// has `seen`, and fails if any is left: the catalog does not know it, and no
/// kernel names a test like it.
fn check_names(unmatched: &mut Vec<&str>, seen: &[String]) -> Result<(), String> {
    unmatched.retain(|filter| !seen.iter().any(|name| matches(name, filter)));
    match unmatched.is_empty() {
        true => Ok(()),
        false => Err(format!("no tests matched: {}", unmatched.join(", "))),
    }
}

/// Runs soak mode for the already-selected `boots`.
#[allow(clippy::too_many_arguments)]
pub(super) fn run(
    options: &Options,
    boots: &[Boot<'_>],
    suites: &Suites,
    expected_failures: &ExpectedFailures,
    targets: &[(Target, Accel)],
    flavor: Flavor,
    mut unmatched: Vec<&str>,
    started: Instant,
) -> Result<(), String> {
    build::build(boots, suites, flavor)?;

    let root = workspace_root()
        .canonicalize()
        .map_err(|err| format!("failed to resolve the workspace root: {err}"))?;
    let temp_logs = root.join("build").join("test-logs");
    let temp_runs = root.join("build").join("test-runs");
    for dir in [&temp_logs, &temp_runs] {
        fs::create_dir_all(dir)
            .map_err(|err| format!("failed to create {}: {err}", dir.display()))?;
    }

    let schedule = options.vary_smp.then(SmpSchedule::host);
    let jobs = options.jobs.unwrap_or(1).clamp(1, boots.len());
    let deadline = options.duration.map(|d| Instant::now() + d);
    let git_commit = git_revision();

    let mut mode_parts = Vec::new();
    if let Some(n) = options.repeat {
        mode_parts.push(format!("{n} round(s)"));
    }
    if let Some(d) = options.duration {
        mode_parts.push(format!("for {}", format_duration(d)));
    }
    if let Some(sched) = &schedule {
        let list = sched
            .counts()
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        mode_parts.push(format!("cpus: {list}"));
    }
    println!(
        "\nsoaking {} boot(s) ({}), {jobs} at a time",
        boots.len(),
        mode_parts.join(", ")
    );
    for (target, accel) in targets {
        println!("{} CPUs: {}", target.as_str(), accel.as_str());
    }

    let _guard = InterruptGuard::install();
    let mut summary = SoakSummary::default();
    let mut json_records: Vec<JsonRecord> = Vec::new();
    let mut failure_seq: u64 = 0;
    let mut round: u64 = 0;

    loop {
        if interrupted() {
            summary.interrupted = true;
            break;
        }
        if options.repeat.is_some_and(|limit| round >= limit) {
            break;
        }
        if deadline.is_some_and(|end| Instant::now() >= end) {
            break;
        }
        round += 1;

        let mut round_boots: Vec<Boot<'_>> = boots.to_vec();
        if let Some(sched) = &schedule {
            let cpus = sched.cpus_for_round(round);
            for boot in &mut round_boots {
                boot.cpus = cpus;
            }
        }

        let round_cpus: Vec<u32> = round_boots.iter().map(|b| b.cpus).collect();
        let queue = Mutex::new(round_boots.iter().enumerate().collect::<VecDeque<_>>());
        let (tx, rx) = mpsc::channel();
        let mut round_interrupted = false;
        let mut seen_names: Vec<String> = Vec::new();

        thread::scope(|scope| {
            for _ in 0..jobs {
                let tx = tx.clone();
                let queue = &queue;
                let temp_logs = &temp_logs;
                let temp_runs = &temp_runs;
                scope.spawn(move || loop {
                    if interrupted() {
                        break;
                    }
                    let next = queue.lock().unwrap().pop_front();
                    let Some((place, boot)) = next else { break };
                    let tag = format!("soak-r{round:04}-{}", boot.id());
                    let log = temp_logs.join(format!("{tag}.log"));
                    let run_dir = temp_runs.join(&tag);
                    let report = boot::run(boot, &run_dir, &log);
                    let _ = fs::remove_dir_all(&run_dir);
                    let _ = tx.send((place, log, report));
                });
            }
            drop(tx);

            for (place, log_path, report) in rx {
                if report.interrupted || interrupted() {
                    let _ = fs::remove_file(&log_path);
                    round_interrupted = true;
                    continue;
                }
                let boot = &round_boots[place];
                let console_bytes = fs::read(&log_path).unwrap_or_default();
                let _ = fs::remove_file(&log_path);
                let console_text = String::from_utf8_lossy(&console_bytes);

                let mut judged = judge(options, expected_failures, boot, report, &log_path);
                judged.retain(|entry| !boot.shared.contains(&entry.raw.name));
                for entry in &judged {
                    seen_names.push(entry.raw.name.clone());
                }

                let selected = select_boot_entries(&boot.name(), judged);
                let tag = round_tag(round, options.repeat, boot.cpus);

                for entry in selected {
                    println!("{tag} {}", report::line(&entry));
                    let mut saved_log = None;
                    if entry.outcome.failed() {
                        failure_seq += 1;
                        let use_log_panic = entry.raw.name == boot.name()
                            || is_boot_fatal_reason(entry.raw.reason.as_deref());
                        let signature = classify_failure(
                            &console_text,
                            entry.raw.reason.as_deref(),
                            use_log_panic,
                        );
                        let archive = FailureArchive {
                            boot,
                            entry: &entry,
                            round,
                            seq: failure_seq,
                            flavor,
                            git_commit: &git_commit,
                            console_bytes: &console_bytes,
                            signature: &signature,
                            now: SystemTime::now(),
                        };
                        match save_failure(&build_dir(boot.target).join("soak"), &archive) {
                            Ok((dir, console_log)) => {
                                println!("  saved failure: {}", report::relative(&dir));
                                saved_log = Some(console_log.clone());
                                summary.record_failure(
                                    entry.kernel,
                                    entry.target,
                                    &entry.raw.name,
                                    entry.cpus,
                                    signature,
                                    console_log,
                                );
                            }
                            Err(err) => {
                                eprintln!("warning: failed to archive soak failure: {err}");
                                summary.record_failure(
                                    entry.kernel,
                                    entry.target,
                                    &entry.raw.name,
                                    entry.cpus,
                                    signature,
                                    log_path.clone(),
                                );
                            }
                        }
                    } else if entry.outcome == Outcome::Skip {
                        summary.record_skip(entry.kernel, entry.target, &entry.raw.name);
                    } else {
                        summary.record_pass(entry.kernel, entry.target, &entry.raw.name);
                    }
                    if options.json.is_some() {
                        json_records.push(JsonRecord {
                            round,
                            entry,
                            saved_log,
                        });
                    }
                }
            }
        });

        if round_interrupted {
            summary.interrupted = true;
            break;
        }
        summary.record_round(&round_cpus);
        // A kernel that failed may not have named all its tests.
        if summary.total_failures() == 0 {
            check_names(&mut unmatched, &seen_names)?;
        }
    }

    if let Some(path) = &options.json {
        write_soak_json(&json_records, path)?;
    }
    println!("{}", summary.render(started.elapsed()));

    let total_failures = summary.total_failures();
    if total_failures > 0 {
        return Err(format!(
            "{total_failures} failure(s) across {} round(s) ({} distinct)",
            summary.completed_rounds,
            summary.distinct_failures()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::commands::DiskDevice;
    use crate::installed::Installation;
    use crate::test::catalog::{self, Image, Variant};
    use crate::test::report::{Raw, Status};

    #[test]
    fn duration_parsing_accepts_valid_units_and_compounds() {
        assert_eq!(parse_duration("30s"), Ok(Duration::from_secs(30)));
        assert_eq!(parse_duration("30m"), Ok(Duration::from_secs(1800)));
        assert_eq!(parse_duration("8h"), Ok(Duration::from_secs(28_800)));
        assert_eq!(parse_duration("1d"), Ok(Duration::from_secs(86_400)));
        assert_eq!(
            parse_duration("1h30m"),
            Ok(Duration::from_secs(3600 + 1800))
        );
        assert_eq!(
            parse_duration("1d2h3m4s"),
            Ok(Duration::from_secs(86_400 + 7_200 + 180 + 4))
        );
        assert_eq!(format_duration(Duration::from_secs(5400)), "1h30m");
        assert_eq!(format_duration(Duration::from_secs(28_800)), "8h");
        assert_eq!(format_duration(Duration::from_secs(45)), "45s");
    }

    #[test]
    fn duration_parsing_rejects_invalid_and_zero_values() {
        for bad in [
            "",
            "0s",
            "0m",
            "0h0m",
            "30",
            "m",
            "-5m",
            "1.5h",
            "10ms",
            "1m2m",
            "10x",
            "999999999999999999999d",
            "1h30",
        ] {
            assert!(parse_duration(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn smp_schedule_caps_at_host_cpus_and_rotates_by_round() {
        let twelve = SmpSchedule::for_host(12);
        assert_eq!(twelve.counts(), &[1, 2, 4, 8]);
        let rounds: Vec<u32> = (1..=10).map(|r| twelve.cpus_for_round(r)).collect();
        assert_eq!(rounds, [1, 2, 4, 8, 1, 2, 4, 8, 1, 2]);

        let six = SmpSchedule::for_host(6);
        assert_eq!(six.counts(), &[1, 2, 4]);
        let rounds: Vec<u32> = (1..=7).map(|r| six.cpus_for_round(r)).collect();
        assert_eq!(rounds, [1, 2, 4, 1, 2, 4, 1]);

        let two = SmpSchedule::for_host(2);
        assert_eq!(two.counts(), &[1, 2]);

        let one = SmpSchedule::for_host(1);
        assert_eq!(one.counts(), &[1]);
        assert_eq!(one.cpus_for_round(5), 1);

        let zero = SmpSchedule::for_host(0);
        assert_eq!(zero.counts(), &[1]);
    }

    #[test]
    fn dedup_boots_collapses_duplicate_cpu_variants() {
        let make = |cpus| Boot {
            kernel: Kernel::Epitaph,
            target: Target::Aarch64,
            accel: Accel::Hvf,
            cpus,
            disk: DiskDevice::VirtioBlk,
            kind: BootKind::Image(Image::User),
            scripts: vec![],
            expected: vec!["user::futex_stress".into()],
            only: vec!["user::futex_stress".into()],
            without: vec![],
            shared: vec![],
            variant: Variant::default(),
        };
        let mut boots = vec![make(1), make(4)];
        dedup_boots(&mut boots);
        assert_eq!(boots.len(), 1);
        assert_eq!(boots[0].cpus, 4);
    }

    #[test]
    fn a_failed_installed_boot_keeps_its_log() {
        let boot = Boot {
            kernel: Kernel::Epitaph,
            target: Target::X86_64,
            accel: Accel::Kvm,
            cpus: 4,
            disk: DiskDevice::VirtioBlk,
            kind: BootKind::Installed(Installation::Upgrades),
            scripts: vec![],
            expected: vec![],
            only: vec![],
            without: vec![],
            shared: vec![],
            variant: Variant::default(),
        };
        let reason = "good: a check of the step failed".to_string();
        let entry = Entry {
            kernel: boot.kernel,
            target: boot.target,
            cpus: boot.cpus,
            raw: Raw::fail(boot.name(), None, reason.clone()),
            outcome: Outcome::Fail,
            log: PathBuf::new(),
            tail: None,
        };
        let soak_dir = std::env::temp_dir().join(format!("epitaph-soak-{}", std::process::id()));
        let saved = save_failure(
            &soak_dir,
            &FailureArchive {
                boot: &boot,
                entry: &entry,
                round: 1,
                seq: 1,
                flavor: Flavor::Debug,
                git_commit: "unknown",
                console_bytes: b"== good\n",
                signature: &Signature {
                    message: reason,
                    frames: vec![],
                },
                now: UNIX_EPOCH,
            },
        );
        let (dir, console) = saved.unwrap();
        assert_eq!(fs::read(console).unwrap(), b"== good\n");
        assert!(!dir.join("kernel.elf").exists());
        let info = fs::read_to_string(dir.join("info.txt")).unwrap();
        assert!(info.contains("reason: good: a check of the step failed\n"));
        fs::remove_dir_all(soak_dir).unwrap();
    }

    #[test]
    fn dedup_boots_loses_no_test() {
        let scripts = catalog::scripts(Flavor::Debug).unwrap();
        let suites = Suites::load().unwrap();
        let targets = [(Target::X86_64, Accel::Tcg), (Target::Aarch64, Accel::Tcg)];
        let kernels = [Kernel::Epitaph, Kernel::Linux];
        let mut boots = catalog::boots(&targets, &kernels, &scripts, &suites);
        let names = |boots: &[Boot<'_>]| -> BTreeSet<_> {
            let of = |boot: &Boot<'_>| {
                let place = (boot.kernel.as_str(), boot.target.as_str());
                let names: Vec<_> = boot.known_names().map(|name| (place, name)).collect();
                names
            };
            boots.iter().flat_map(of).collect()
        };
        let (count, before) = (boots.len(), names(&boots));
        dedup_boots(&mut boots);
        assert!(boots.len() < count);
        assert_eq!(names(&boots), before);
    }

    #[test]
    fn a_name_that_no_boot_reports_is_an_error() {
        let seen = ["ktest::user_mm::fork", "boot::ktest"].map(str::to_string);
        assert!(check_names(&mut vec!["user_mm::fork"], &seen).is_ok());
        let error = check_names(&mut vec!["user_mm", "user::headless_vt"], &seen);
        assert_eq!(
            error,
            Err("no tests matched: user::headless_vt".to_string())
        );
    }

    #[test]
    fn panic_signature_skips_plumbing_and_groups_identical_sites() {
        let log_a = "\
Epitaph panic: attempt to subtract with overflow at crates/kernel/src/mm/space.rs:142
Epitaph stopped in 0xffff80001 0xffff80002

The kernel stopped in:
    __rustc::rust_begin_unwind at crates/kernel/src/main.rs:12:5
    kernel::calls::Stop::print at crates/kernel/src/calls.rs:71:13
    kernel::panic at crates/kernel/src/lib.rs:172:9
    core::panicking::panic_const_sub_overflow at library/core/src/panicking.rs:180:5
    kernel::mm::space::unmap at crates/kernel/src/mm/space.rs:142:21
    kernel::syscall::mm::munmap at crates/kernel/src/syscall/mm.rs:88:9
    kernel::syscall::dispatch at crates/kernel/src/syscall/mod.rs:410:12
    kernel::arch::aarch64::trap::sync at crates/kernel/src/arch/aarch64/trap.rs:95:5
";
        let log_b = "\
different boot output before the panic
Epitaph panic: attempt to subtract with overflow at crates/kernel/src/mm/space.rs:142
Epitaph stopped in 0xffff80001 0xffff80002

The kernel stopped in:
    __rustc::rust_begin_unwind at crates/kernel/src/main.rs:12:5
    kernel::calls::Stop::print at crates/kernel/src/calls.rs:71:13
    kernel::panic at crates/kernel/src/lib.rs:172:9
    core::panicking::panic_const_sub_overflow at library/core/src/panicking.rs:180:5
    kernel::mm::space::unmap at crates/kernel/src/mm/space.rs:142:21
    kernel::syscall::mm::munmap at crates/kernel/src/syscall/mm.rs:88:9
    kernel::syscall::dispatch at crates/kernel/src/syscall/mod.rs:410:12
    kernel::other_caller at crates/kernel/src/other.rs:12:1
";
        let log_other_caller = "\
Epitaph panic: attempt to subtract with overflow at crates/kernel/src/mm/space.rs:142
Epitaph stopped in 0xffff80001 0xffff80009

The kernel stopped in:
    kernel::panic at crates/kernel/src/lib.rs:172:9
    kernel::mm::space::unmap at crates/kernel/src/mm/space.rs:142:21
    kernel::process::exit::exit_space at crates/kernel/src/process/exit.rs:77:5
    kernel::process::exit::do_exit at crates/kernel/src/process/exit.rs:120:9
";
        let sig_a = classify_failure(log_a, Some("did not finish: Epitaph panic: ..."), true);
        let sig_b = classify_failure(log_b, Some("did not finish: Epitaph panic: ..."), true);
        let sig_c = classify_failure(
            log_other_caller,
            Some("did not finish: Epitaph panic: ..."),
            true,
        );

        assert_eq!(sig_a, sig_b);
        assert_eq!(
            sig_a.message,
            "Epitaph panic: attempt to subtract with overflow at crates/kernel/src/mm/space.rs:142"
        );
        assert_eq!(
            sig_a.frames,
            [
                "kernel::mm::space::unmap at crates/kernel/src/mm/space.rs:142:21",
                "kernel::syscall::mm::munmap at crates/kernel/src/syscall/mm.rs:88:9",
                "kernel::syscall::dispatch at crates/kernel/src/syscall/mod.rs:410:12",
            ]
        );
        assert_ne!(sig_a, sig_c);
    }

    #[test]
    fn exceptions_group_by_kind_and_frames_ignoring_volatile_addresses() {
        let log_1 = "\
Epitaph exception kind=page_fault fault_addr=0x0000000000000018 ip=0xffff800000123456 esr=0x96000004
The kernel stopped in:
    kernel::uring::submit at crates/kernel/src/uring/mod.rs:210:11
    kernel::syscall::uring::enter at crates/kernel/src/syscall/uring.rs:45:9
";
        let log_2 = "\
Epitaph exception kind=page_fault fault_addr=0x0000000000000040 ip=0xffff800000123456 esr=0x96000005
The kernel stopped in:
    kernel::uring::submit at crates/kernel/src/uring/mod.rs:210:11
    kernel::syscall::uring::enter at crates/kernel/src/syscall/uring.rs:45:9
";
        let sig_1 = classify_failure(log_1, Some("did not finish: Epitaph exception"), true);
        let sig_2 = classify_failure(log_2, Some("did not finish: Epitaph exception"), true);
        assert_eq!(sig_1, sig_2);
        assert_eq!(sig_1.message, "Epitaph exception kind=page_fault");
        assert_eq!(sig_1.frames.len(), 2);
    }

    #[test]
    fn hangs_and_normal_failures_keep_their_own_reasons() {
        let hang_log =
            "boot log...\nThe machine hung:\nCPU 0 in the kernel:\n    kernel::sync::lock\n";
        let hang_sig = classify_failure(
            hang_log,
            Some("did not finish: the console was silent for 15 s"),
            true,
        );
        assert_eq!(hang_sig.message, "the console was silent for 15 s");
        assert!(hang_sig.frames.is_empty());

        // A clean test failure in a boot that later panicked keeps its own reason.
        let later_panic_log = "Epitaph panic: later test broke at foo.rs:9\n";
        let clean_fail = classify_failure(later_panic_log, Some("expected 42, got 7"), false);
        assert_eq!(clean_fail.message, "expected 42, got 7");
        assert!(clean_fail.frames.is_empty());
    }

    #[test]
    fn summary_groups_repeated_failures_and_tracks_cpu_counts() {
        let mut summary = SoakSummary::default();
        let panic_sig = Signature {
            message: "Epitaph panic: resident underflow at space.rs:88".into(),
            frames: vec!["kernel::mm::space::unmap at space.rs:88:5".into()],
        };
        let hang_sig = Signature {
            message: "the console was silent for 15 s".into(),
            frames: vec![],
        };

        summary.record_round(&[1]);
        summary.record_pass(Kernel::Epitaph, Target::Aarch64, "disk::uring_stress");

        summary.record_round(&[2]);
        summary.record_failure(
            Kernel::Epitaph,
            Target::Aarch64,
            "disk::uring_stress",
            2,
            panic_sig.clone(),
            PathBuf::from("build/aarch64/soak/r2/console.log"),
        );

        summary.record_round(&[4]);
        summary.record_failure(
            Kernel::Epitaph,
            Target::Aarch64,
            "disk::uring_stress",
            4,
            panic_sig.clone(),
            PathBuf::from("build/aarch64/soak/r3/console.log"),
        );

        summary.record_round(&[8]);
        summary.record_failure(
            Kernel::Epitaph,
            Target::Aarch64,
            "disk::uring_stress",
            8,
            hang_sig.clone(),
            PathBuf::from("build/aarch64/soak/r4/console.log"),
        );

        assert_eq!(summary.total_failures(), 3);
        assert_eq!(summary.distinct_failures(), 2);
        let stats = &summary.tests[&(
            Kernel::Epitaph,
            Target::Aarch64,
            "disk::uring_stress".to_string(),
        )];
        assert_eq!(stats.rounds, 4);
        assert_eq!(stats.failed, 3);
        assert_eq!(stats.failures[&panic_sig].count, 2);
        assert_eq!(
            stats.failures[&panic_sig].sample_log,
            PathBuf::from("build/aarch64/soak/r2/console.log")
        );
        assert_eq!(stats.failures[&hang_sig].count, 1);

        let rendered = summary.render(Duration::from_secs(12));
        assert!(rendered.contains("disk::uring_stress"));
        assert!(rendered.contains("2x  epitaph aarch64 disk::uring_stress (smp2=1, smp4=1)"));
        assert!(rendered.contains("1x  epitaph aarch64 disk::uring_stress (smp8=1)"));
        assert!(rendered.contains("build/aarch64/soak/r2/console.log"));
        assert!(rendered.contains("build/aarch64/soak/r4/console.log"));
        assert!(rendered.contains("2 distinct failure(s)"));
    }

    #[test]
    fn boot_entry_selection_avoids_double_counting_and_not_run_casualties() {
        let entry = |name: &str, outcome: Outcome, reason: Option<&str>| Entry {
            kernel: Kernel::Epitaph,
            target: Target::Aarch64,
            cpus: 4,
            raw: Raw {
                name: name.into(),
                status: match outcome {
                    Outcome::Pass => Status::Pass,
                    Outcome::Skip => Status::Skip,
                    _ => Status::Fail,
                },
                duration: None,
                reason: reason.map(str::to_string),
                said: Vec::new(),
                changes: None,
            },
            outcome,
            log: PathBuf::new(),
            tail: None,
        };

        // Test A panics, test B is "not run", boot::disk fails -> only test A kept.
        let picked = select_boot_entries(
            "boot::disk",
            vec![
                entry(
                    "disk::a",
                    Outcome::Fail,
                    Some("did not finish: Epitaph panic: x"),
                ),
                entry("disk::b", Outcome::Fail, Some("not run: Epitaph panic: x")),
                entry("boot::disk", Outcome::Fail, Some("Epitaph panic: x")),
            ],
        );
        assert_eq!(picked.len(), 1);
        assert_eq!(picked[0].raw.name, "disk::a");

        // ktest panic aborts the suite and emits a "panic:" reason on the test ->
        // boot::ktest is not double-counted alongside it.
        let ktest_picked = select_boot_entries(
            "boot::ktest",
            vec![
                entry("ktest::a", Outcome::Fail, Some("panic: boom at a.rs:10")),
                entry(
                    "boot::ktest",
                    Outcome::Fail,
                    Some("suite aborted: panic in a"),
                ),
            ],
        );
        assert_eq!(ktest_picked.len(), 1);
        assert_eq!(ktest_picked[0].raw.name, "ktest::a");

        // Early boot panic before any test runs -> boot::disk kept.
        let early = select_boot_entries(
            "boot::disk",
            vec![
                entry(
                    "disk::a",
                    Outcome::Fail,
                    Some("not run: Epitaph panic: early"),
                ),
                entry("boot::disk", Outcome::Fail, Some("Epitaph panic: early")),
            ],
        );
        assert_eq!(early.len(), 1);
        assert_eq!(early[0].raw.name, "boot::disk");

        // Test passes, then machine fails to power off -> both kept.
        let shutdown_hang = select_boot_entries(
            "boot::disk",
            vec![
                entry("disk::a", Outcome::Pass, None),
                entry(
                    "boot::disk",
                    Outcome::Fail,
                    Some("the machine did not power off after the suite ended"),
                ),
            ],
        );
        let names: Vec<&str> = shutdown_hang.iter().map(|e| e.raw.name.as_str()).collect();
        assert_eq!(names, ["disk::a", "boot::disk"]);
    }

    #[test]
    fn utc_formatting_handles_epoch_and_leap_day() {
        assert_eq!(
            format_utc(UNIX_EPOCH),
            ("19700101-000000".into(), "1970-01-01T00:00:00Z".into())
        );
        // 2024-02-29T12:34:56Z = 1709210096
        let leap = UNIX_EPOCH + Duration::from_secs(1_709_210_096);
        assert_eq!(
            format_utc(leap),
            ("20240229-123456".into(), "2024-02-29T12:34:56Z".into())
        );
    }
}
