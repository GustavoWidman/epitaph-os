//! The disk and the optical drive that xtask gives the machine, when a command
//! fails and the link does not.

use super::*;
use crate::{
    sync::SpinLock,
    test::{Test, TestResult},
};

pub(crate) const TESTS: &[Test] = &[("refused_commands", refused_commands)];

/// The ports with a drive.
pub(super) static PORTS: SpinLock<Vec<(Arc<Controller>, usize)>> = SpinLock::new(Vec::new());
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
