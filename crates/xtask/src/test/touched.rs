//! How much of a machine's memory was ever written, as its host sees it: what
//! the guest's kernel says of its own use leaves out what it took before it
//! began to count.
//!
//! The guest asks with a line of its own on the console, [`PREFIX`] and a
//! name, at a time of its choosing.

use std::fs;
use std::path::Path;

use crate::monitor::{Commands, Monitor};
use crate::platform::Target;
use crate::utils::path_as_str;

const PREFIX: &str = "\x1eEPM ";
const PAGE: usize = 4096;
/// The memory QEMU copies at once.
const PIECE: u64 = 128 << 20;

/// The name in `line`, if it asks for a look at the machine's memory.
pub(super) fn asked(line: &str) -> Option<&str> {
    let name = &line[line.find(PREFIX)? + PREFIX.len()..];
    Some(name.trim()).filter(|name| !name.is_empty())
}

/// Counts the pages of a machine that hold anything but zeros, and says so as
/// the result `<name>_touched`, beside the `memory` it has, `<name>_memory`. A
/// page that was written with zeros alone, or cleared, does not count. The
/// machine stands still meanwhile.
pub(super) fn report(
    monitor: &Monitor,
    target: Target,
    memory: &str,
    name: &str,
    work_dir: &Path,
) -> Result<String, String> {
    let bytes = bytes_of(memory)?;
    let mut commands = monitor.connect()?;
    commands.run(r#"{"execute":"stop"}"#)?;
    let touched = touched_pages(&mut commands, memory_base(target), bytes, work_dir);
    commands.run(r#"{"execute":"cont"}"#)?;
    Ok(format!(
        "bench {name}_memory {} KiB\nbench {name}_touched {} KiB\n",
        bytes >> 10,
        touched? * PAGE / 1024
    ))
}

/// How many of the pages in the `bytes` from the physical address `base` on
/// hold anything but zeros. `work_dir` takes a copy of a piece at a time.
fn touched_pages(
    commands: &mut Commands,
    base: u64,
    bytes: u64,
    work_dir: &Path,
) -> Result<usize, String> {
    let piece = work_dir.join("memory");
    let mut touched = 0;
    for at in (0..bytes).step_by(PIECE as usize) {
        commands.run(&format!(
            r#"{{"execute":"pmemsave","arguments":{{"val":{},"size":{},"filename":"{}"}}}}"#,
            base + at,
            PIECE.min(bytes - at),
            path_as_str(&piece)?
        ))?;
        let contents =
            fs::read(&piece).map_err(|err| format!("no copy of the machine's memory: {err}"))?;
        let pages = contents.chunks(PAGE);
        touched += pages.filter(|page| page.iter().any(|&b| b != 0)).count();
    }
    let _ = fs::remove_file(&piece);
    Ok(touched)
}

/// Where the memory of a machine starts. Less than 2 GiB lie in one piece.
fn memory_base(target: Target) -> u64 {
    match target {
        Target::X86_64 => 0,
        Target::Aarch64 => 1 << 30,
    }
}

/// How much `memory` is, as QEMU's `-m` takes it.
fn bytes_of(memory: &str) -> Result<u64, String> {
    let bad = || format!("no size of a machine's memory: {memory}");
    let (number, unit) = memory.split_at_checked(memory.len() - 1).ok_or_else(bad)?;
    let shift = match unit {
        "M" => 20,
        "G" => 30,
        _ => return Err(bad()),
    };
    let number: u64 = number.parse().map_err(|_| bad())?;
    Ok(number << shift)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_asks_by_name() {
        assert_eq!(asked("~ # \x1eEPM idle_console\r"), Some("idle_console"));
        assert_eq!(asked("printf '\\036EPM idle_console'"), None);
        assert_eq!(asked("\x1eEPM "), None);
    }

    #[test]
    fn sizes_are_read_as_qemu_does() {
        assert_eq!(bytes_of("512M"), Ok(512 << 20));
        assert_eq!(bytes_of("2G"), Ok(2 << 30));
        assert!(bytes_of("2").is_err());
    }
}
