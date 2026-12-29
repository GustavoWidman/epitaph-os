//! All of a machine's memory, as its host sees it.

use std::fs::{self, OpenOptions};
use std::path::Path;
use std::process::Command;
use std::thread;

use crate::monitor::Monitor;
use crate::platform::Target;
use crate::utils::cli::bytes_of;
use crate::utils::{path_as_str, run_command};

/// How much QEMU copies at once.
const PIECE: u64 = 128 << 20;

/// Has `see` go through the memory of a machine, which has as much as `memory`
/// says, a piece after the other, with the address of each. The machine stands
/// still meanwhile.
pub(super) fn look(
    monitor: &Monitor,
    target: Target,
    memory: &str,
    work_dir: &Path,
    mut see: impl FnMut(u64, &[u8]),
) -> Result<(), String> {
    let (base, bytes) = (base(target), bytes_of(memory)?);
    // QEMU writes to a file by name. A pipe takes no room on the disk.
    let pipe = work_dir.join("memory");
    let _ = fs::remove_file(&pipe);
    run_command(Command::new("mkfifo").arg(&pipe), "make a pipe")?;
    let mut commands = monitor.connect()?;
    commands.run(r#"{"execute":"stop"}"#)?;
    let seen = (0..bytes).step_by(PIECE as usize).try_for_each(|at| {
        let command = format!(
            r#"{{"execute":"pmemsave","arguments":{{"val":{},"size":{},"filename":"{}"}}}}"#,
            base + at,
            PIECE.min(bytes - at),
            path_as_str(&pipe)?
        );
        let piece = thread::scope(|scope| {
            let reader = scope.spawn(|| fs::read(&pipe));
            let answer = commands.run(&command);
            if answer.is_err() {
                // The reader waits for somebody to write.
                let _ = OpenOptions::new().write(true).open(&pipe);
            }
            let piece = reader.join().expect("the reader does not panic");
            answer.and_then(|()| {
                piece.map_err(|err| format!("no copy of the machine's memory: {err}"))
            })
        })?;
        see(base + at, &piece);
        Ok(())
    });
    commands.run(r#"{"execute":"cont"}"#)?;
    let _ = fs::remove_file(&pipe);
    seen
}

/// Where the memory of a machine starts. Less than 2 GiB lie in one piece.
fn base(target: Target) -> u64 {
    match target {
        Target::X86_64 => 0,
        Target::Aarch64 => 1 << 30,
    }
}
