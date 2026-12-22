//! The host's end of the virtio console that `host_console` tests, which
//! says on the serial port what the host is to do.

use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc;
use std::thread;

use crate::utils::path_as_str;

/// The test that needs it.
pub(super) const TEST: &str = "disk::host_console";
const PREFIX: &str = "host-console ";
/// What the guest hears first from each connection.
const GREETING: &[u8] = b"ready";
/// How long the text is that the host pastes, more than the guest has room for.
const PASTE: usize = 64 << 10;

/// The step that `line` of the serial port asks for.
pub(super) fn asked(line: &str) -> Option<&str> {
    line.trim().strip_prefix(PREFIX)
}

pub(super) struct HostConsole {
    socket: PathBuf,
    connection: Option<UnixStream>,
    /// What goes to the guest.
    replies: Option<mpsc::Sender<Vec<u8>>>,
}

impl HostConsole {
    pub(super) fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        Self {
            socket: env::temp_dir().join(format!("epitaph-{}-{number}.hvc", process::id())),
            connection: None,
            replies: None,
        }
    }

    /// The console, for QEMU.
    pub(super) fn args(&self) -> Result<[String; 6], String> {
        let path = path_as_str(&self.socket)?;
        let chardev = format!("socket,id=host,path={path},server=on,wait=off");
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

    pub(super) fn run(&mut self, step: &str) -> Result<(), String> {
        match step {
            "connect" => self
                .connect()
                .map_err(|err| format!("no connection to the console of the guest: {err}"))?,
            "leave" => self.leave(),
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
    }
}
