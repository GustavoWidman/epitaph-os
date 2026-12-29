//! A test whose machine has another one beside it, at the other end of the
//! cable of its card. That one runs the same test on Linux with `serves` among
//! the kernel's options, and is up before the first starts.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Instant;

use super::boot::{Report, Session};
use super::catalog::{nfs_options, Boot, Kernel};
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

pub(super) fn run(boot: &Boot, work_dir: &Path, log: &Path) -> Report {
    let failed = |why| Report {
        results: vec![Raw::fail(boot.name(), None, why)],
        tail: None,
        interrupted: false,
    };
    let cable = socket_path();
    let mut other = boot.clone();
    other.kernel = Kernel::Linux;
    other.cpus = CPUS;
    other.variant.cable = Some(Cable::At(cable.clone()));
    other.variant.options = Some("serves".into());
    // What only Epitaph does.
    (other.variant.rests, other.variant.handover) = (false, None);
    let mut server = match Session::start(&other, &work_dir.join("beside")) {
        Ok(server) => server,
        Err(why) => return failed(format!("the machine beside: {why}")),
    };
    let (mut console, mut stderr) = (Vec::new(), String::new());
    let is_up = wait_for_serial_contains(
        &mut server.child,
        &server.rx,
        Instant::now() + scaled(other.time_limit()),
        &mut console,
        &mut stderr,
        READY.as_bytes(),
    );
    let report = match is_up {
        Ok(()) => {
            let mut boot = boot.clone();
            boot.variant.cable = Some(Cable::To(cable.clone()));
            boot.variant.options = boot.variant.alone.and_then(nfs_options);
            match Session::start(&boot, work_dir) {
                Ok(session) => session.run(&boot, work_dir, log),
                Err(why) => failed(why),
            }
        }
        Err(why) => failed(format!("the machine beside does not serve: {why}")),
    };
    let _ = server.child.kill();
    let _ = server.child.wait();
    let _ = fs::remove_file(&cable);
    for output in server.rx.iter() {
        match output {
            QemuOutput::Stdout(chunk) => console.extend_from_slice(&chunk),
            QemuOutput::Stderr(text) => stderr.push_str(&text),
        }
    }
    let text = format!("{}{stderr}", String::from_utf8_lossy(&console));
    let _ = fs::write(log.with_extension("beside.log"), text);
    report
}
