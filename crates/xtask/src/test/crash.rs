//! Crash tests: one kernel writes to a copy of the disk with
//! `/libexec/crash` until the host kills QEMU at a point the seed picks;
//! the host recovers a copy of the crashed disk, with `e2fsck`, which must
//! find nothing to fix past the journal and the orphans, or as a mount of
//! Cairn does, before and after which `cairn-check` must find no fault;
//! then a kernel boots the crashed disk, which replays the journal or the
//! log at mount, and lists what is there. Every file the writer said it
//! made durable must be there with its contents, and once the second boot
//! powers off, the disk must be clean.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use super::boot::{copy_disk, data_drive, Report, Session, DISK};
use super::catalog::{Boot, Crash, Kernel, Workload};
use super::report::Raw;
use super::stacks;
use crate::commands::{drive_args, scaled, Drive, QemuOutput};
use crate::disk::{self, RootFs};
use crate::net::Card;

const BOOT_TIMEOUT: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(20);
const MEMORY: &str = "2G";
/// The earliest and the span of the kill after the writer says it is
/// ready. It writes for eight seconds, so every kill lands while it does.
const KILL_AFTER: Duration = Duration::from_millis(300);
const KILL_SPAN_MS: u64 = 3500;
/// The journal of the `journal` workload's disk: 1024 blocks.
const JOURNAL_MIB: u32 = 4;
/// What a thread that starts Epitaph has to leave of its stack of 32 KiB.
const SPARE_STACK: usize = 8 << 10;

/// What the writer says it made durable, by path: `hash size`.
type Files = BTreeMap<String, String>;

pub(super) fn run(boot: &Boot, crash: Crash, work_dir: &Path, log: &Path) -> Report {
    report(boot, log, |output| {
        crash_and_check(boot, crash, work_dir, output)
    })
}

/// The result of a boot whose driver is `work`, which leaves in `log` what it
/// put out.
pub(super) fn report(
    boot: &Boot,
    log: &Path,
    work: impl FnOnce(&mut String) -> Result<(), String>,
) -> Report {
    let start = Instant::now();
    let mut output = String::new();
    let result = work(&mut output);
    if super::soak::interrupted() {
        return Report {
            results: Vec::new(),
            tail: None,
            interrupted: true,
        };
    }
    let _ = fs::write(log, &output);
    match result {
        Ok(()) => Report {
            results: vec![Raw::pass(boot.name(), start.elapsed())],
            tail: None,
            interrupted: false,
        },
        Err(reason) => Report {
            results: vec![Raw::fail(boot.name(), Some(start.elapsed()), reason)],
            tail: Some(tail(&output)),
            interrupted: false,
        },
    }
}

fn crash_and_check(
    boot: &Boot,
    crash: Crash,
    work_dir: &Path,
    output: &mut String,
) -> Result<(), String> {
    fs::create_dir_all(work_dir)
        .map_err(|err| format!("failed to create {}: {err}", work_dir.display()))?;
    let image = copy_disk(boot, &crash.root.image_path(boot.target), work_dir)?;
    let run = format!(
        "crash /libexec/crash {} {} {}\n",
        crash.seed,
        crash.workload.as_str(),
        crash.writer.as_str()
    );
    let root = crash.root;
    root.set_etc(&image, work_dir, &[("test-run", run.as_bytes())])?;
    if crash.workload == Workload::Journal && root == RootFs::Ext4 {
        // The smallest log mke2fs makes, which the workload fills several
        // times a second, so kills land while it is checkpointed too.
        disk::set_journal_size(&image, JOURNAL_MIB)?;
    }

    // Each workload's seeds kill at their own points.
    let point = splitmix64(crash.seed + 1000 * crash.workload as u64);
    let delay = KILL_AFTER + Duration::from_millis(point % KILL_SPAN_MS);
    output.push_str(&format!(
        "== {} writes the {} workload; the host kills it {} ms after it is ready\n",
        crash.writer.as_str(),
        crash.workload.as_str(),
        delay.as_millis()
    ));
    let synced = write_until_killed(boot, crash.writer, &image, work_dir, delay, output)?;

    root.recover_copy(&image, work_dir)
        .map_err(|err| format!("a copy of the crashed disk could not be recovered: {err}"))?;

    output.push_str(&format!(
        "== {} replays the crashed disk and lists it\n",
        crash.checker.as_str()
    ));
    let found = check(boot, crash.checker, &image, work_dir, output)?;
    for (path, want) in &synced {
        match found.get(path) {
            Some(got) if got == want => {}
            Some(got) => {
                return Err(format!(
                    "{path} was synced as {want} and is {got} after the crash"
                ))
            }
            None => return Err(format!("{path} was synced and is gone after the crash")),
        }
    }
    root.fsck(&image)
        .map_err(|err| format!("the disk is damaged after the second boot: {err}"))?;
    output.push_str(&format!(
        "== {} synced files survived on a clean disk\n",
        synced.len()
    ));
    Ok(())
}

/// Runs the one test of `boot`, which says when the host may reset the machine,
/// goes on writing, and looks at what is left once the machine is up again.
pub(super) fn reset(boot: &Boot, work_dir: &Path, log: &Path) -> Report {
    const READY: &str = "reset: ready";
    let limit = scaled(2 * boot.time_limit());
    let work = |output: &mut String| {
        let mut session = Session::start(boot, work_dir)?;
        let mut console = Console::default();
        let start = Instant::now();
        let mut was_reset = false;
        let result = loop {
            if super::soak::interrupted() {
                break Err("interrupted".to_string());
            }
            if !console.poll(&session.rx) {
                break Ok(());
            }
            if let Some(line) = console.fatal() {
                break Err(format!("the kernel failed: {line}"));
            }
            if start.elapsed() > limit {
                break Err("the machine did not power off".to_string());
            }
            if !was_reset && console.has(READY) {
                was_reset = true;
                // QEMU was told to exit instead.
                let commands = [
                    r#"{"execute":"set-action","arguments":{"reboot":"reset"}}"#,
                    r#"{"execute":"system_reset"}"#,
                ];
                let mut commands = commands.iter();
                let sent = session
                    .monitor
                    .connect()
                    .and_then(|mut monitor| commands.try_for_each(|line| monitor.run(line)));
                if let Err(why) = sent {
                    break Err(why);
                }
            }
        };
        let _ = session.child.kill();
        let _ = session.child.wait();
        output.push_str(&console.text());
        result?;
        if !was_reset {
            return Err(format!("the test never said `{READY}`"));
        }
        let test = boot.variant.alone.unwrap_or_default();
        let short = test.rsplit("::").next().unwrap_or(test);
        if let Some(line) = console.line_with(&format!("EPT test {short} fail")) {
            return Err(line);
        }
        if !console.has(&format!("EPT test {short} pass")) {
            return Err("the test did not end after the reset".to_string());
        }
        boot.kind.root_fs().fsck(&work_dir.join(DISK))
    };
    let mut done = report(boot, log, work);
    // The boot has one test, which ends as it does.
    let test = boot.only.iter().zip(&done.results).map(|(name, raw)| Raw {
        name: name.clone(),
        status: raw.status,
        duration: raw.duration,
        reason: raw.reason.clone(),
        said: Vec::new(),
        changes: None,
    });
    let test: Vec<Raw> = test.collect();
    done.results.extend(test);
    done
}

/// The machine's network card, which nothing uses: its driver starts before the
/// root is mounted, as on a server.
fn card() -> Card {
    Card {
        isolated: true,
        ..Card::default()
    }
}

/// Boots `kernel` on `image`, which runs the writer, and kills QEMU
/// `delay` after the writer is ready. Returns what it synced.
fn write_until_killed(
    boot: &Boot,
    kernel: Kernel,
    image: &Path,
    work_dir: &Path,
    delay: Duration,
    output: &mut String,
) -> Result<Files, String> {
    let disks = drive_args(boot.target, boot.disk, &[data_drive(image)])?;
    let mut session = Session::spawn(kernel, boot, disks, Some(&card()), MEMORY, work_dir)?;
    let mut console = Console::default();
    let start = Instant::now();
    let mut kill_at = None;
    let stopped = loop {
        if super::soak::interrupted() {
            break Err("interrupted".to_string());
        }
        if !console.poll(&session.rx) {
            break Err("QEMU closed its console before the kill".to_string());
        }
        if let Some(line) = console.fatal() {
            break Err(format!("the writer's kernel failed: {line}"));
        }
        let now = Instant::now();
        if kill_at.is_none() && console.has("crash: ready") {
            kill_at = Some(now + delay);
        }
        match kill_at {
            Some(at) if now >= at => break Ok(()),
            None if now.duration_since(start) > scaled(BOOT_TIMEOUT) => {
                break Err("the writer never said it was ready".to_string())
            }
            _ => {}
        }
        if let Ok(Some(status)) = session.child.try_wait() {
            break Err(format!("QEMU exited ({status}) before the kill"));
        }
    };
    let _ = session.child.kill();
    let _ = session.child.wait();
    while console.poll(&session.rx) {}
    output.push_str(&console.text());
    stopped?;
    if console.has("EPT test crash fail") {
        return Err("the writer failed before the kill".to_string());
    }
    Ok(console.records("crash: synced "))
}

/// Boots `kernel` on the crashed `image` until it powers off, and returns
/// every file it found under `/crash`.
fn check(
    boot: &Boot,
    kernel: Kernel,
    image: &Path,
    work_dir: &Path,
    output: &mut String,
) -> Result<Files, String> {
    let drives = [data_drive(image)];
    let console = run_to_end(
        boot,
        kernel,
        &drives,
        MEMORY,
        BOOT_TIMEOUT,
        work_dir,
        output,
    )?;
    if !console.has("crash: checked") || !console.has("EPT test crash pass") {
        return Err("the checker did not list the disk".to_string());
    }
    if console.has(" abort reason=") {
        return Err("the checker's boot did not end as it should".to_string());
    }
    if kernel == Kernel::Epitaph {
        spares_its_stack(&console)?;
    }
    Ok(console.records("crash: file "))
}

/// Fails unless each thread that started Epitaph, one of which mounts the
/// root, left enough of its stack.
fn spares_its_stack(console: &Console) -> Result<(), String> {
    match stacks::least_left(console.lines().iter().map(|line| &**line), "large") {
        Some(left) if left >= SPARE_STACK => Ok(()),
        Some(left) => Err(format!("a thread left {left} bytes of its stack")),
        None => Err("the kernel did not say what is left of a stack".to_string()),
    }
}

/// Boots `kernel` with `drives` until it powers off, which it has to within
/// `limit`, and returns what it said.
pub(super) fn run_to_end(
    boot: &Boot,
    kernel: Kernel,
    drives: &[Drive],
    memory: &str,
    limit: Duration,
    work_dir: &Path,
    output: &mut String,
) -> Result<Console, String> {
    let disks = drive_args(boot.target, boot.disk, drives)?;
    let mut session = Session::spawn(kernel, boot, disks, Some(&card()), memory, work_dir)?;
    let mut console = Console::default();
    let start = Instant::now();
    let stopped = loop {
        if super::soak::interrupted() {
            break Err("interrupted".to_string());
        }
        let open = console.poll(&session.rx);
        if let Some(line) = console.fatal() {
            break Err(format!("the kernel failed: {line}"));
        }
        if let Ok(Some(_)) = session.child.try_wait() {
            if !open {
                break Ok(());
            }
        } else if start.elapsed() > scaled(limit) {
            break Err("the machine did not power off".to_string());
        }
    };
    let _ = session.child.kill();
    let _ = session.child.wait();
    while console.poll(&session.rx) {}
    output.push_str(&console.text());
    stopped.map(|()| console)
}

/// A machine's console and stderr as they arrive.
#[derive(Default)]
pub(super) struct Console {
    bytes: Vec<u8>,
    /// How much of `bytes`, in whole lines, was searched for a fatal error.
    checked: usize,
    stderr: String,
}

impl Console {
    /// Takes what arrived within a poll interval; returns false once both
    /// pipes are closed.
    pub(super) fn poll(&mut self, rx: &mpsc::Receiver<QemuOutput>) -> bool {
        match rx.recv_timeout(POLL) {
            Ok(QemuOutput::Stdout(chunk)) => self.bytes.extend_from_slice(&chunk),
            Ok(QemuOutput::Stderr(text)) => self.stderr.push_str(&text),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => return false,
        }
        true
    }

    /// How many bytes came so far.
    pub(super) fn heard(&self) -> usize {
        self.bytes.len()
    }

    pub(super) fn text(&self) -> String {
        let mut text = String::from_utf8_lossy(&self.bytes).replace(['\r', '\x1e'], "");
        text.push_str(&self.stderr);
        text
    }

    /// The complete lines so far.
    fn lines(&self) -> Vec<String> {
        let text = String::from_utf8_lossy(&self.bytes).replace(['\r', '\x1e'], "");
        let complete = text.rfind('\n').map_or(0, |end| end + 1);
        text[..complete].lines().map(str::to_string).collect()
    }

    pub(super) fn has(&self, needle: &str) -> bool {
        self.lines().iter().any(|line| line.contains(needle))
    }

    /// The first line with `needle` in it.
    pub(super) fn line_with(&self, needle: &str) -> Option<String> {
        self.lines().into_iter().find(|line| line.contains(needle))
    }

    /// The first line of those that came since the last call in which a
    /// kernel says that it failed. The checker lists thousands of files, and
    /// QEMU may hand over a byte at a time.
    fn fatal(&mut self) -> Option<String> {
        let unread = &self.bytes[self.checked..];
        let end = unread.iter().rposition(|&byte| byte == b'\n')? + 1;
        self.checked += end;
        String::from_utf8_lossy(&unread[..end])
            .replace(['\r', '\x1e'], "")
            .lines()
            .find(|line| {
                [
                    "Epitaph panic:",
                    "Kernel panic - not syncing",
                    "Epitaph init exited",
                ]
                .iter()
                .any(|pattern| line.contains(pattern))
            })
            .map(str::to_string)
    }

    /// `path -> "hash size"` of the lines that start with `prefix`.
    fn records(&self, prefix: &str) -> Files {
        self.lines()
            .iter()
            .filter_map(|line| {
                let rest = &line[line.find(prefix)? + prefix.len()..];
                let mut fields = rest.split_whitespace();
                let (path, hash, size) = (fields.next()?, fields.next()?, fields.next()?);
                Some((path.to_string(), format!("{hash} {size}")))
            })
            .collect()
    }
}

pub(super) fn tail(output: &str) -> String {
    let lines: Vec<&str> = output
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    lines[lines.len().saturating_sub(15)..].join("\n")
}

fn splitmix64(seed: u64) -> u64 {
    let mut z = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// The guest checkpoints only after verifying its synced prefix. Leave
/// the original log volume untouched for replay by the second guest.
pub(super) fn cut_journal(boot: &Boot, work: &Path, log: &Path, seed: u64) -> Result<(), String> {
    let mut session = Session::start(boot, work)?;
    let mut console = Console::default();
    let deadline = Instant::now() + scaled(Duration::from_secs(120));
    let result = loop {
        if !console.poll(&session.rx) || Instant::now() > deadline || super::soak::interrupted() {
            break Err(format!("no journal checkpoint, see {}", log.display()));
        }
        if let Some(line) = console.fatal() {
            break Err(line);
        }
        if console.has("journal checkpoint ready") {
            std::thread::sleep(Duration::from_millis(splitmix64(seed) % 100));
            break session.child.kill().map_err(|e| e.to_string());
        }
    };
    let _ = session.child.kill();
    let _ = session.child.wait();
    fs::write(log, console.text()).map_err(|e| e.to_string())?;
    result
}
