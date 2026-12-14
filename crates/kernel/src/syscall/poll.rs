//! `poll` and `ppoll`.

use alloc::{vec, vec::Vec};
use core::time::Duration;

use abi::{Errno, Pod, Pollfd};
use vfs::{FdTable, PollEvents};

use super::{time::deadline_after, time::read_duration, Result};
use crate::{poll, process::current, time, time::Instant, uaccess};

/// Events reported whether or not they were asked for.
const ALWAYS: u32 = PollEvents::ERR.0 | PollEvents::HUP.0 | PollEvents::NVAL.0;

pub fn poll(fds: u64, count: u64, timeout_ms: i32) -> Result {
    let deadline =
        (timeout_ms >= 0).then(|| deadline_after(Duration::from_millis(timeout_ms as u64)));
    wait(fds, count, deadline)
}

/// The signal mask argument waits for signal delivery to mean something.
pub fn ppoll(fds: u64, count: u64, timeout: u64) -> Result {
    let deadline = match timeout {
        0 => None,
        address => Some(deadline_after(read_duration(address)?)),
    };
    wait(fds, count, deadline)
}

fn wait(address: u64, count: u64, deadline: Option<Instant>) -> Result {
    let files = current().thread().files();
    if count > u64::from(files.limit()) {
        return Err(Errno::EINVAL);
    }
    let mut bytes = vec![0u8; count as usize * size_of::<Pollfd>()];
    uaccess::copy_from_user(address, &mut bytes)?;
    let mut fds: Vec<Pollfd> = bytes
        .chunks_exact(size_of::<Pollfd>())
        .map(|chunk| Pollfd::read_from(chunk).expect("whole pollfd"))
        .collect();
    let ready = loop {
        let seen = poll::generation();
        let ready = scan(&files, &mut fds);
        if ready > 0 || deadline.is_some_and(|deadline| time::now() >= deadline) {
            break ready;
        }
        poll::wait(seen, deadline);
    };
    let bytes: Vec<u8> = fds.iter().flat_map(|fd| fd.as_bytes().to_vec()).collect();
    uaccess::copy_to_user(address, &bytes)?;
    Ok(ready)
}

/// Fills in `revents` and counts the descriptors with any.
fn scan(files: &FdTable, fds: &mut [Pollfd]) -> u64 {
    let mut ready = 0;
    for fd in fds {
        fd.revents = 0;
        if fd.fd < 0 {
            continue;
        }
        let events = match files.get(fd.fd) {
            Ok(file) => file.poll().0,
            Err(_) => PollEvents::NVAL.0,
        };
        fd.revents = (events & (fd.events as u16 as u32 | ALWAYS)) as i16;
        if fd.revents != 0 {
            ready += 1;
        }
    }
    ready
}
