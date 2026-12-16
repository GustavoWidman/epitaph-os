//! How much of a machine's memory was ever written, as its host sees it: what
//! the guest's kernel says of its own use leaves out what it took before it
//! began to count.
//!
//! The guest asks with a line of its own on the console, [`PREFIX`] and a
//! name, at a time of its choosing.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use crate::platform::Target;
use crate::utils::path_as_str;

const PREFIX: &str = "\x1eEPM ";
const PAGE: usize = 4096;
/// The memory QEMU copies at once.
const PIECE: u64 = 128 << 20;
const TIMEOUT: Duration = Duration::from_secs(20);

/// The name in `line`, if it asks for a look at the machine's memory.
pub(super) fn asked(line: &str) -> Option<&str> {
    let name = &line[line.find(PREFIX)? + PREFIX.len()..];
    Some(name.trim()).filter(|name| !name.is_empty())
}

/// Where a machine's QEMU takes commands. The socket goes with this.
pub(super) struct Monitor(PathBuf);

impl Monitor {
    /// One no other machine uses, in the temporary directory, since a build
    /// directory's path may be longer than a socket's may be.
    pub(super) fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        Self(env::temp_dir().join(format!("epitaph-{}-{number}.qmp", process::id())))
    }

    /// The arguments that have QEMU listen on it.
    pub(super) fn args(&self) -> Result<[String; 2], String> {
        let path = path_as_str(&self.0)?;
        Ok(["-qmp".into(), format!("unix:{path},server=on,wait=off")])
    }

    /// Counts the pages of the machine that hold anything but zeros, and says
    /// so as the result `<name>_touched`, beside the memory it has,
    /// `<name>_memory`. A page that was written with zeros alone, or cleared,
    /// does not count. The machine stands still meanwhile.
    pub(super) fn report(
        &self,
        target: Target,
        memory: &str,
        name: &str,
        work_dir: &Path,
    ) -> Result<String, String> {
        let bytes = bytes_of(memory)?;
        let mut commands = Commands::connect(&self.0)?;
        commands.run(r#"{"execute":"stop"}"#)?;
        let touched = touched_pages(&mut commands, memory_base(target), bytes, work_dir);
        commands.run(r#"{"execute":"cont"}"#)?;
        Ok(format!(
            "bench {name}_memory {} KiB\nbench {name}_touched {} KiB\n",
            bytes >> 10,
            touched? * PAGE / 1024
        ))
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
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

/// A connection to QEMU's monitor, a line of JSON each way.
struct Commands(BufReader<UnixStream>);

impl Commands {
    fn connect(socket: &Path) -> Result<Self, String> {
        let fail = |err| format!("no connection to QEMU's monitor: {err}");
        let stream = UnixStream::connect(socket).map_err(fail)?;
        stream.set_read_timeout(Some(TIMEOUT)).map_err(fail)?;
        let mut commands = Self(BufReader::new(stream));
        commands.run(r#"{"execute":"qmp_capabilities"}"#)?;
        Ok(commands)
    }

    /// Runs `command`, past what QEMU says on its own.
    fn run(&mut self, command: &str) -> Result<(), String> {
        let fail = |err| format!("QEMU does not answer {command}: {err}");
        writeln!(self.0.get_mut(), "{command}").map_err(fail)?;
        loop {
            let mut line = String::new();
            if self.0.read_line(&mut line).map_err(fail)? == 0 {
                return Err(format!("QEMU ended before it answered {command}"));
            }
            if line.starts_with(r#"{"return""#) {
                return Ok(());
            }
            if line.starts_with(r#"{"error""#) {
                return Err(format!("QEMU refused {command}: {}", line.trim()));
            }
        }
    }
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
