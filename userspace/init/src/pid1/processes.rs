//! What `/proc` says of a process.

use std::fs;

use unit::manager::Pid;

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
