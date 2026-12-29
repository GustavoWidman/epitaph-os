//! What `/proc` says of a process.

use std::fs::{self, File};
use std::io::Read;
use std::os::unix::ffi::OsStrExt;

use unit::journal::Process;
use unit::manager::Pid;

/// How much of its arguments every entry of a process has.
const ARGUMENTS: u64 = 4096;

/// Every process there is.
pub fn all() -> impl Iterator<Item = Pid> {
    let entries = fs::read_dir("/proc").into_iter().flatten().flatten();
    entries.filter_map(|entry| entry.file_name().to_str()?.parse().ok())
}

/// `/proc/PID/stat`.
pub struct Stat(Vec<u8>);

impl Stat {
    pub fn of(pid: Pid) -> Option<Stat> {
        fs::read(format!("/proc/{pid}/stat")).ok().map(Stat)
    }

    /// The field that proc(5) counts as `number`, from 3 on.
    fn field(&self, number: usize) -> Option<&str> {
        // The name in parentheses before them can itself contain spaces,
        // closing parentheses, newlines and bytes outside UTF-8.
        let fields = self.0.rsplit(|&byte| byte == b')').next()?;
        let mut fields = fields
            .split(u8::is_ascii_whitespace)
            .filter(|field| !field.is_empty());
        std::str::from_utf8(fields.nth(number - 3)?).ok()
    }

    /// Whether the process has a controlling terminal.
    pub fn has_terminal(&self) -> bool {
        self.field(7).is_some_and(|terminal| terminal != "0")
    }

    /// Whether it is one of the kernel's own, if the file says it.
    pub fn is_kernel_thread(&self) -> Option<bool> {
        const PF_KTHREAD: u32 = 0x0020_0000;
        let flags: u32 = self.field(9)?.parse().ok()?;
        Some(flags & PF_KTHREAD != 0)
    }
}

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
