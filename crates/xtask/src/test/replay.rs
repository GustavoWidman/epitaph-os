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

const LOG_BYTES: u64 = 2 << 30;
const MEMORY: &str = "3G";
/// How long the workload may take.
const WRITING: Duration = Duration::from_secs(120);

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
    let [before, subject, written] = ["before", "subject", "log"].map(|name| {
        let file = format!("{name}.img");
        work_dir.join(file)
    });
    run.root.make_empty(&before)?;
    copy_file(&before, &subject)?;
    blank_file(&written, LOG_BYTES)?;
    let mut boot_with = |kernel, args: &str, disk: &Path, limit| {
        let image = copy_disk(boot, &root, work_dir)?;
        let line = format!("replay /libexec/replay {args}\n");
        disk::set_etc(&image, work_dir, &[("test-run", line.as_bytes())])?;
        let drives = [
            data_drive(&image),
            Drive {
                id: "subject",
                ..data_drive(disk)
            },
            Drive {
                id: "log",
                ..data_drive(&written)
            },
        ];
        run_to_end(boot, kernel, &drives, MEMORY, limit, work_dir, output)
    };
    let fs = run.root.as_str();
    let args = format!(
        "write {} {} {} {fs}",
        run.seed,
        run.workload.as_str(),
        run.writer.as_str()
    );
    let console = boot_with(run.writer, &args, &subject, WRITING)?;
    if !console.has("EPT test replay pass") {
        return Err("the workload was not logged".to_string());
    }
    let limit = boot.time_limit();
    let console = boot_with(
        run.checker,
        &format!("check {} {fs}", run.seed),
        &before,
        limit,
    )?;
    if let Some(fault) = console.line_with("replay: FAULT") {
        return Err(fault);
    }
    match console.has("replay: checked") && console.has("EPT test replay pass") {
        true => Ok(()),
        false => Err("the checker did not get through the log".to_string()),
    }
}
