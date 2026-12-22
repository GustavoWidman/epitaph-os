//! What `/proc` says of a process.

use std::fs::{self, File};
use std::io::Read;
use std::os::unix::ffi::OsStrExt;

use unit::journal::Process;
use unit::manager::Pid;

/// How much of its arguments every entry of a process has.
const ARGUMENTS: u64 = 4096;

/// The program of a process as the journal has it.
pub fn describe(pid: Pid) -> Process {
    let mut process = Process::default();
    let comm = fs::read(format!("/proc/{pid}/comm")).unwrap_or_default();
    let exe = fs::read_link(format!("/proc/{pid}/exe")).unwrap_or_default();
    let mut arguments = Vec::new();
    if let Ok(file) = File::open(format!("/proc/{pid}/cmdline")) {
        let _ = file.take(ARGUMENTS).read_to_end(&mut arguments);
    }
    process.set_program(&comm, exe.as_os_str().as_bytes(), &arguments);
    process
}

/// The name of the program a process runs, as the kernel has it.
pub fn program(pid: Pid) -> Option<String> {
    let name = fs::read_to_string(format!("/proc/{pid}/comm")).ok()?;
    Some(name.trim_end().to_string())
}

/// The command line of a process, or its name in brackets if it has none.
pub fn command_line(pid: Pid) -> Option<String> {
    let line = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let line = String::from_utf8_lossy(&line);
    let line = line.trim_end_matches('\0').replace(['\0', '\n'], " ");
    match line.is_empty() {
        true => program(pid).map(|name| format!("[{name}]")),
        false => Some(line),
    }
}
