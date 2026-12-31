//! A test whose machine has another one beside it, at the other end of the
//! cable of its card. That one runs the same test with `serves` among the
//! kernel's options, on Linux unless the test is about Epitaph's server, and is
//! up before the first starts.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Instant;

use super::boot::{Report, Session};
use super::catalog::{nfs_options, Boot};
use super::report::Raw;
use crate::commands::{scaled, wait_for_serial_contains, QemuOutput};
use crate::net::Cable;

/// What the other machine says once it serves.
const READY: &str = "nfs_beside: serves";
const CPUS: u32 = 2;

/// Where a cable goes, which nobody else has. The directory of the boot may have
/// too long a name for a socket.
fn socket_path() -> PathBuf {
    static CABLES: AtomicU32 = AtomicU32::new(0);
    let number = CABLES.fetch_add(1, Ordering::Relaxed);
    env::temp_dir().join(format!("epitaph-cable-{}-{number}", process::id()))
}

/// The other machine, which serves.
pub(super) struct Beside {
    machine: Session,
    cable: PathBuf,
    console: Vec<u8>,
    stderr: String,
}

impl Beside {
    /// Starts it like `boot`, with these `options`, and waits until it serves.
    pub(super) fn start(
        boot: &Boot,
        options: &str,
        work_dir: &Path,
        log: &Path,
    ) -> Result<Self, String> {
        let cable = socket_path();
        let mut other = boot.clone();
        other.kernel = boot.kernel_beside();
        other.cpus = CPUS;
        other.variant.cable = Some(Cable::At(cable.clone()));
        other.variant.options = Some(options.into());
        // What only Epitaph does.
        (other.variant.rests, other.variant.handover) = (false, None);
        let machine = Session::start(&other, &work_dir.join("beside"))
            .map_err(|why| format!("the machine beside: {why}"))?;
        let mut beside = Self {
            machine,
            cable,
            console: Vec::new(),
            stderr: String::new(),
        };
        let is_up = wait_for_serial_contains(
            &mut beside.machine.child,
            &beside.machine.rx,
            Instant::now() + scaled(other.time_limit()),
            &mut beside.console,
            &mut beside.stderr,
            READY.as_bytes(),
        );
        match is_up {
            Ok(()) => Ok(beside),
            Err(why) => {
                beside.end(log);
                Err(format!("the machine beside does not serve: {why}"))
            }
        }
    }

    /// The end of its cable that is for the machine of the test.
    pub(super) fn cable(&self) -> Cable {
        Cable::To(self.cable.clone())
    }

    /// Switches it off, and writes what it said beside the `log` of the test.
    pub(super) fn end(mut self, log: &Path) {
        let _ = self.machine.child.kill();
        let _ = self.machine.child.wait();
        let _ = fs::remove_file(&self.cable);
        for output in self.machine.rx.iter() {
            match output {
                QemuOutput::Stdout(chunk) => self.console.extend_from_slice(&chunk),
                QemuOutput::Stderr(text) => self.stderr.push_str(&text),
            }
        }
        let text = format!("{}{}", String::from_utf8_lossy(&self.console), self.stderr);
        let _ = fs::write(log.with_extension("beside.log"), text);
    }
}

pub(super) fn run(boot: &Boot, work_dir: &Path, log: &Path) -> Report {
    let failed = |why| Report {
        results: vec![Raw::fail(boot.name(), None, why)],
        tail: None,
        interrupted: false,
    };
    let server = match Beside::start(boot, "serves", work_dir, log) {
        Ok(server) => server,
        Err(why) => return failed(why),
    };
    let mut boot = boot.clone();
    boot.variant.cable = Some(server.cable());
    boot.variant.options = boot.variant.alone.and_then(nfs_options);
    let report = match Session::start(&boot, work_dir) {
        Ok(session) => session.run(&boot, work_dir, log),
        Err(why) => failed(why),
    };
    server.end(log);
    report
}
