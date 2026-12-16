//! `kcmp`.

use alloc::sync::Arc;

use abi::Errno;
use spin::Once;

use super::{signal::find_thread, Result};
use crate::{
    process::{Pid, Shared, Thread},
    random,
};

const KCMP_FILE: u32 = 0;
const KCMP_VM: u32 = 1;
const KCMP_FILES: u32 = 2;
const KCMP_FS: u32 = 3;
const KCMP_SIGHAND: u32 = 4;
const KCMP_IO: u32 = 5;
const KCMP_SYSVSEM: u32 = 6;

/// Compares what two threads have: 0 if it is the same, 1 or 2 for an order
/// that lets a program sort many. The caller has to have the right to look
/// into both.
pub fn kcmp(first: Pid, second: Pid, kind: u32, fd1: u64, fd2: u64) -> Result {
    let tasks = [find_thread(None, first)?.1, find_thread(None, second)?.1];
    for task in &tasks {
        let thread = task.user().ok_or(Errno::ESRCH)?;
        let allowed = thread.process().check_inspect();
        allowed.map_err(|_| Errno::EPERM)?;
    }
    let identity = |index: usize, fd: u64| -> Result<usize> {
        let thread = tasks[index].user().ok_or(Errno::ESRCH)?;
        let shared = match kind {
            KCMP_FILE => return file(thread, fd),
            KCMP_VM => Shared::Memory,
            KCMP_FILES => Shared::Files,
            KCMP_FS => Shared::Fs,
            KCMP_SIGHAND => Shared::SignalHandlers,
            KCMP_IO => Shared::Io,
            KCMP_SYSVSEM => Shared::Undo,
            _ => return Err(Errno::EINVAL),
        };
        Ok(thread.identity(shared))
    };
    let (first, second) = (disguise(identity(0, fd1)?), disguise(identity(1, fd2)?));
    Ok(match first.cmp(&second) {
        core::cmp::Ordering::Equal => 0,
        core::cmp::Ordering::Less => 1,
        core::cmp::Ordering::Greater => 2,
    })
}

/// The open file that descriptor `fd` of `thread` names.
fn file(thread: &Thread, fd: u64) -> Result<usize> {
    let files = thread.live_files().ok_or(Errno::EBADF)?;
    let fd = i32::try_from(fd).map_err(|_| Errno::EBADF)?;
    Ok(Arc::as_ptr(&files.get(fd)?) as usize)
}

/// Another number for each address, so that the order says nothing of where
/// the kernel keeps things.
fn disguise(address: usize) -> u64 {
    static SECRET: Once<[u64; 2]> = Once::new();
    let [mask, factor] = *SECRET.call_once(|| {
        let mut bytes = [0; 16];
        random::fill(&mut bytes);
        let (mask, factor) = bytes.split_at(8);
        [mask, factor].map(|half| u64::from_ne_bytes(half.try_into().expect("8 bytes")))
    });
    (address as u64 ^ mask).wrapping_mul(factor | 1)
}
