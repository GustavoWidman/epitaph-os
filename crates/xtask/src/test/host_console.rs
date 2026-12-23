//! The host's end of the virtio console that `host_console` tests, and that
//! the test runner says its last words on. The guest asks on the serial port
//! for what the host is to do.

use std::env;
use std::fs;
#[cfg(target_os = "linux")]
use std::io;
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{self, Child};
#[cfg(target_os = "linux")]
use std::ptr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use super::report::Raw;
use crate::utils::path_as_str;

/// The test that needs it.
const TEST: &str = "disk::host_console";
/// That what the guest wrote last before it turned the machine off got here.
pub(super) const LAST_WORDS_TEST: &str = "user::last_words";
const PREFIX: &str = "host-console ";
/// What the guest hears first from each connection.
const GREETING: &[u8] = b"ready";
/// How long the text is that the host pastes, more than the guest has room for.
const PASTE: usize = 64 << 10;
/// How many messages the guest's last words are. The runner has the same
/// number.
const LAST_WORDS: usize = 100;
/// How long QEMU takes nothing from the guest when it is to hold.
#[cfg(target_os = "linux")]
const HOLD: Duration = Duration::from_millis(500);

/// Whether the machine that runs the tests `expected` needs the console.
pub(super) fn is_needed(expected: &[String]) -> bool {
    expected
        .iter()
        .any(|name| name == TEST || name == LAST_WORDS_TEST)
}

/// The step that `line` of the serial port asks for.
pub(super) fn asked(line: &str) -> Option<&str> {
    line.trim().strip_prefix(PREFIX)
}

pub(super) struct HostConsole {
    socket: PathBuf,
    /// Where QEMU writes all that the guest sends, whether anybody is
    /// connected or not.
    log: PathBuf,
    connection: Option<UnixStream>,
    /// What goes to the guest.
    replies: Option<mpsc::Sender<Vec<u8>>>,
}

impl HostConsole {
    pub(super) fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let socket = env::temp_dir().join(format!("epitaph-{}-{number}.hvc", process::id()));
        Self {
            log: socket.with_extension("hvc-log"),
            socket,
            connection: None,
            replies: None,
        }
    }

    /// The console, for QEMU.
    pub(super) fn args(&self) -> Result<[String; 6], String> {
        let path = path_as_str(&self.socket)?;
        let log = path_as_str(&self.log)?;
        let chardev = format!("socket,id=host,path={path},server=on,wait=off,logfile={log}");
        Ok([
            "-device",
            "virtio-serial-pci",
            "-chardev",
            &chardev,
            "-device",
            "virtconsole,chardev=host",
        ]
        .map(str::to_string))
    }

    /// Does `step` to the console of `qemu`.
    pub(super) fn run(&mut self, step: &str, qemu: &Child) -> Result<(), String> {
        match step {
            "connect" => self
                .connect()
                .map_err(|err| format!("no connection to the console of the guest: {err}"))?,
            "leave" => self.leave(),
            #[cfg(target_os = "linux")]
            "hold" => hold(qemu).map_err(|err| format!("cannot hold QEMU: {err}"))?,
            // The words come as well without it, but may be gone by the end.
            #[cfg(not(target_os = "linux"))]
            "hold" => {
                let _ = qemu;
            }
            "paste" => {
                let text = (0..PASTE).map(|at| (at ^ at >> 8 ^ at >> 16) as u8);
                let replies = self.replies.as_ref().ok_or("a paste without a host")?;
                let _ = replies.send(text.collect());
            }
            _ => return Err(format!("unknown step of the console test: {step}")),
        }
        Ok(())
    }

    /// Sends back what comes, however long the guest takes to read it.
    fn connect(&mut self) -> std::io::Result<()> {
        let mut input = UnixStream::connect(&self.socket)?;
        let mut output = input.try_clone()?;
        self.connection = Some(input.try_clone()?);
        output.write_all(GREETING)?;
        let (tx, rx) = mpsc::channel::<Vec<u8>>();
        self.replies = Some(tx.clone());
        thread::spawn(move || {
            let mut chunk = vec![0; 64 << 10];
            while let Ok(count @ 1..) = input.read(&mut chunk) {
                if tx.send(chunk[..count].to_vec()).is_err() {
                    return;
                }
            }
        });
        thread::spawn(move || {
            for chunk in rx {
                if output.write_all(&chunk).is_err() {
                    return;
                }
            }
        });
        Ok(())
    }

    /// Whether all of the guest's last words got here. For a machine that is
    /// off.
    pub(super) fn check_last_words(&self) -> Raw {
        let name = LAST_WORDS_TEST.to_string();
        let got = match fs::read(&self.log) {
            Ok(got) => String::from_utf8_lossy(&got).into_owned(),
            Err(err) => return Raw::fail(name, None, format!("no log of the console: {err}")),
        };
        let has = |number: &usize| got.contains(&format!("last words {number}\r\n"));
        match (1..=LAST_WORDS).filter(has).count() {
            LAST_WORDS => Raw::pass(name, Duration::ZERO),
            count => Raw::fail(name, None, format!("{count} of {LAST_WORDS} messages came")),
        }
    }

    fn leave(&mut self) {
        self.replies = None;
        if let Some(connection) = self.connection.take() {
            let _ = connection.shutdown(Shutdown::Both);
        }
    }
}

impl Drop for HostConsole {
    fn drop(&mut self) {
        self.leave();
        let _ = fs::remove_file(&self.socket);
        let _ = fs::remove_file(&self.log);
    }
}

/// Keeps the main thread of `qemu` from running for [`HOLD`]. That thread
/// takes what the guest sends, and turns the machine off, while the CPUs of
/// the guest have threads of their own.
#[cfg(target_os = "linux")]
fn hold(qemu: &Child) -> io::Result<()> {
    let pid = libc::pid_t::try_from(qemu.id()).map_err(io::Error::other)?;
    let trace = |request, what| {
        let nothing = ptr::null_mut::<libc::c_void>();
        // SAFETY: none of the requests here reads or writes our memory.
        match unsafe { libc::ptrace(request, pid, nothing, nothing) } {
            -1 => Err(io::Error::other(format!(
                "{what}: {}",
                io::Error::last_os_error()
            ))),
            _ => Ok(()),
        }
    };
    let waits = format!("{} ", libc::SYS_ppoll);
    trace(libc::PTRACE_SEIZE, "seize")?;
    loop {
        trace(libc::PTRACE_INTERRUPT, "interrupt")?;
        let mut status = 0;
        // SAFETY: `status` is ours to write to.
        if unsafe { libc::waitpid(pid, &mut status, libc::__WALL) } != pid {
            return Err(io::Error::last_os_error());
        }
        if !libc::WIFSTOPPED(status) {
            return Err(io::Error::other("QEMU ended"));
        }
        // Anywhere else it may have the lock that the CPUs need for the
        // serial port.
        if fs::read_to_string(format!("/proc/{pid}/syscall"))?.starts_with(&waits) {
            break;
        }
        trace(libc::PTRACE_CONT, "continue")?;
        thread::sleep(Duration::from_millis(1));
    }
    thread::sleep(HOLD);
    trace(libc::PTRACE_DETACH, "detach")
}
