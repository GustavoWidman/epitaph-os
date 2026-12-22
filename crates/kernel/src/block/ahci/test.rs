//! The disk and the optical drive that xtask gives the machine, when a command
//! fails and the link does not.

use super::*;
use crate::{
    block::{devices, Batch, Segment},
    dma::Shared,
    sync::SpinLock,
    test::{Test, TestResult},
};

pub(crate) const TESTS: &[Test] = &[
    ("refused_commands", refused_commands),
    ("recovered_link_error", recovered_link_error),
];

/// The ports with a drive.
pub(super) static PORTS: SpinLock<Vec<(Arc<Controller>, usize)>> = SpinLock::new(Vec::new());
/// What a port reports beside its own events when it is asked next.
pub(super) static EVENTS: AtomicU32 = AtomicU32::new(0);
/// How often ports were reset.
pub(super) static RESETS: AtomicU32 = AtomicU32::new(0);

fn drives() -> Vec<Drive> {
    let ports = PORTS.lock().clone();
    let drive = |(hba, index)| Drive {
        hba,
        index,
        medium: None,
    };
    ports.into_iter().map(drive).collect()
}

/// A command that the drive refuses fails, and leaves the link and the
/// commands after it alone.
fn refused_commands() -> TestResult {
    const NO_COMMAND: u8 = 0xff;
    let drives = drives();
    if drives.len() != 2 {
        return Err("a disk and an optical drive");
    }
    for drive in drives {
        let packet = drive.port().disk.get().unwrap().packet;
        let resets = RESETS.load(Ordering::Relaxed);
        let run = |command| drive.exclusive(|port| port.admin(command, None, 512));
        if run(Command::new(NO_COMMAND)).err() != Some("command aborted") {
            return Err("the drive takes a command that there is not");
        }
        if RESETS.load(Ordering::Relaxed) != resets {
            return Err("a refused command resets the link");
        }
        let (page, _) = run(Command::identify(packet))?;
        if page.iter().all(|&byte| byte == 0) {
            return Err("the drive has no identity after a refused command");
        }
    }
    Ok(())
}

/// The controller recovers from an error of the link during a read. The read
/// goes on, and so does the link.
fn recovered_link_error() -> TestResult {
    const NOT_FATAL: u32 = 1 << 26;
    const BYTES: usize = 4096;
    let mut disks = devices().into_iter();
    let disk = disks
        .find(|disk| disk.name == "sdb")
        .ok_or("no SATA disk")?;
    let page = Shared::new(BYTES)?;
    page.store(0, 0xa5u8);
    let segment = Segment {
        phys: page.address(0),
        len: BYTES as u32,
    };
    let mut batch = Batch::new(&disk);
    batch.read(0, segment).map_err(|_| "a read was refused")?;
    let resets = RESETS.load(Ordering::Relaxed);
    EVENTS.store(NOT_FATAL, Ordering::Relaxed);
    let read = batch.submit().wait();
    if EVENTS.swap(0, Ordering::Relaxed) != 0 {
        return Err("the port was not asked what happened");
    }
    if read.is_err() || page.load::<u8>(0) != 0 {
        return Err("the read fails");
    }
    match RESETS.load(Ordering::Relaxed) == resets {
        true => Ok(()),
        false => Err("a recovered error resets the link"),
    }
}
