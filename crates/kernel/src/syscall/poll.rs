//! `poll` and `ppoll`.

use alloc::{vec, vec::Vec};
use core::time::Duration;

use abi::{Errno, Pod, Pollfd};
use vfs::{FdTable, PollEvents};

use super::{signal::check_set_size, time::deadline_after, time::read_duration, Result};
use crate::{
    poll,
    process::{current, signal::UNBLOCKABLE},
    time,
    time::Instant,
    uaccess,
};

/// Events reported whether or not they were asked for.
const ALWAYS: u32 = PollEvents::ERR.0 | PollEvents::HUP.0 | PollEvents::NVAL.0;

pub fn poll(fds: u64, count: u64, timeout_ms: i32) -> Result {
    let deadline =
        (timeout_ms >= 0).then(|| deadline_after(Duration::from_millis(timeout_ms as u64)));
    wait(fds, count, deadline)
}

/// `ppoll`: `poll` with a `timespec` timeout, under the signal mask at
/// `sigmask` for the duration of the call. A signal that interrupts it is
/// delivered under that mask, and the old mask comes back on the way out.
pub fn ppoll(fds: u64, count: u64, timeout: u64, sigmask: u64, set_size: u64) -> Result {
    let deadline = match timeout {
        0 => None,
        address => Some(deadline_after(read_duration(address)?)),
    };
    if sigmask == 0 {
        return wait(fds, count, deadline);
    }
    check_set_size(set_size)?;
    let mask: u64 = uaccess::read(sigmask)?;
    let current = current();
    let thread = current.thread();
    thread.with_signals(|signals| {
        signals.saved_mask = Some(signals.mask);
        signals.mask = mask & !UNBLOCKABLE;
    });
    let result = wait(fds, count, deadline);
    if result != Err(Errno::EINTR) {
        // The handler of the signal that interrupts the call runs under the
        // call's mask; delivery puts the saved mask back afterwards.
        thread.with_signals(|signals| {
            if let Some(saved) = signals.saved_mask.take() {
                signals.mask = saved;
            }
        });
    }
    result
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
        poll::wait(seen, deadline)?;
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
