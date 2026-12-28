//! QEMU's monitor, over a Unix socket of the machine's own, and the commands
//! it takes there.

use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use crate::utils::path_as_str;

const TIMEOUT: Duration = Duration::from_secs(20);

/// Where a machine's QEMU takes commands. The socket goes with this.
pub(crate) struct Monitor(PathBuf);

impl Monitor {
    /// One no other machine uses, in the temporary directory, since a build
    /// directory's path may be longer than a socket's may be.
    pub(crate) fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        Self(env::temp_dir().join(format!("epitaph-{}-{number}.qmp", process::id())))
    }

    /// The arguments that have QEMU listen on it.
    pub(crate) fn args(&self) -> Result<[String; 2], String> {
        let path = path_as_str(&self.0)?;
        Ok(["-qmp".into(), format!("unix:{path},server=on,wait=off")])
    }

    /// QEMU talks to one at a time.
    pub(crate) fn connect(&self) -> Result<Commands, String> {
        let fail = |err| format!("no connection to QEMU's monitor: {err}");
        let stream = UnixStream::connect(&self.0).map_err(fail)?;
        stream.set_read_timeout(Some(TIMEOUT)).map_err(fail)?;
        let mut commands = Commands(BufReader::new(stream));
        commands.run(r#"{"execute":"qmp_capabilities"}"#)?;
        Ok(commands)
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// A connection to QEMU's monitor, a line of JSON each way.
pub(crate) struct Commands(BufReader<UnixStream>);

impl Commands {
    /// Runs `command`.
    pub(crate) fn run(&mut self, command: &str) -> Result<(), String> {
        self.answer(command).map(drop)
    }

    /// What the monitor for people says of all registers of all CPUs.
    pub(crate) fn registers(&mut self) -> Result<String, String> {
        let answer = self.answer(
            r#"{"execute":"human-monitor-command","arguments":{"command-line":"info registers -a"}}"#,
        )?;
        let text = answer.trim().trim_start_matches(r#"{"return": ""#);
        Ok(text.trim_end_matches(r#""}"#).replace(r"\r\n", "\n"))
    }

    /// The line that answers `command`, past what QEMU says on its own.
    fn answer(&mut self, command: &str) -> Result<String, String> {
        let fail = |err| format!("QEMU does not answer {command}: {err}");
        writeln!(self.0.get_mut(), "{command}").map_err(fail)?;
        loop {
            let mut line = String::new();
            if self.0.read_line(&mut line).map_err(fail)? == 0 {
                return Err(format!("QEMU ended before it answered {command}"));
            }
            if line.starts_with(r#"{"return""#) {
                return Ok(line);
            }
            if line.starts_with(r#"{"error""#) {
                return Err(format!("QEMU refused {command}: {}", line.trim()));
            }
        }
    }

    /// Writes what the machine's screen shows to `file`, as a PPM picture.
    pub(crate) fn take_picture(&mut self, file: &Path) -> Result<(), String> {
        self.run(&format!(
            r#"{{"execute":"screendump","arguments":{{"filename":"{}"}}}}"#,
            path_as_str(file)?
        ))
    }
}
