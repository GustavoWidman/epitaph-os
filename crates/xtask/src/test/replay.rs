//! Replay tests: one kernel runs a workload on a small disk through
//! `log-writes` of the device mapper, which logs every write, flush and
//! durable write. Then a kernel gets the disk as it was before and the log,
//! and looks at what a power cut after each flush and each durable write
//! leaves, and at what one between two flushes can leave: `/libexec/replay`
//! mounts it, reads every file that was durable by then and checks the
//! filesystem. A crash test looks at one moment.

use std::fs;
use std::path::Path;
use std::time::Duration;

use super::boot::{blank_file, copy_disk, data_drive, Report};
use super::catalog::{Boot, Crash, Image};
use super::crash::{report, run_to_end};
use crate::commands::Drive;
use crate::disk;
use crate::utils::copy_file;

/// The room for the log of one run. Must match `/libexec/replay`'s.
const LOG_BYTES: u64 = 512 << 20;
const MEMORY: &str = "3G";
/// How long the workload of one run may take, and the look at it.
const WRITING: Duration = Duration::from_secs(60);
const CHECKING: Duration = Duration::from_secs(300);
/// The first seed and how many follow it, unless `EPITAPH_REPLAY` has others.
const SEEDS: (u64, u64) = (1, 4);

/// The seeds that `EPITAPH_REPLAY` asks for: `17`, or `17+8` for eight from
/// there on.
fn seeds() -> Result<(u64, u64), String> {
    let Ok(text) = std::env::var("EPITAPH_REPLAY") else {
        return Ok(SEEDS);
    };
    let (first, count) = text.split_once('+').unwrap_or((&text, "1"));
    match (first.parse(), count.parse()) {
        (Ok(first), Ok(count)) if count > 0 => Ok((first, count)),
        _ => Err(format!("EPITAPH_REPLAY is SEED or SEED+COUNT, not {text}")),
    }
}

pub(super) fn run(boot: &Boot, run: Crash, work_dir: &Path, log: &Path) -> Report {
    report(boot, log, |output| {
        write_and_check(boot, run, work_dir, output)
    })
}

fn write_and_check(
    boot: &Boot,
    run: Crash,
    work_dir: &Path,
    output: &mut String,
) -> Result<(), String> {
    fs::create_dir_all(work_dir)
        .map_err(|err| format!("failed to create {}: {err}", work_dir.display()))?;
    let root = Image::Xfstests
        .disk_path(boot.target)
        .expect("the xfstests boot has a disk");
    let (first, count) = seeds()?;
    let [before, subject, written] = ["before", "subject", "log"].map(|name| {
        let file = format!("{name}.img");
        work_dir.join(file)
    });
    run.root.make_empty(&before)?;
    copy_file(&before, &subject)?;
    blank_file(&written, count * LOG_BYTES)?;
    let mut boot_with = |kernel, args: &str, limit| {
        let image = copy_disk(boot, &root, work_dir)?;
        let line = format!("replay /libexec/replay {args}\n");
        disk::set_etc(&image, work_dir, &[("test-run", line.as_bytes())])?;
        let drives = [
            data_drive(&image),
            Drive {
                id: "before",
                ..data_drive(&before)
            },
            Drive {
                id: "subject",
                ..data_drive(&subject)
            },
            Drive {
                id: "log",
                ..data_drive(&written)
            },
        ];
        run_to_end(boot, kernel, &drives, MEMORY, limit, work_dir, output)
    };
    let limit = |run: Duration| boot.time_limit() + run * count as u32;
    let fs = run.root.as_str();
    let args = format!(
        "write {first} {count} {} {} {fs}",
        run.workload.as_str(),
        run.writer.as_str()
    );
    let mut console = boot_with(run.writer, &args, limit(WRITING))?;
    if !console.has("EPT test replay pass") {
        return Err("the workload was not logged".to_string());
    }
    let mut console = boot_with(
        run.checker,
        &format!("check {first} {count} {fs}"),
        limit(CHECKING),
    )?;
    if let Some(fault) = console.line_with("replay: FAULT") {
        return Err(fault);
    }
    match console.has("replay: checked") && console.has("EPT test replay pass") {
        true => Ok(()),
        false => Err("the checker did not get through the log".to_string()),
    }
}
