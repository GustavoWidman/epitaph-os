//! `signalfd`: the calling thread's pending signals in a set, read as
//! `signalfd_siginfo` records instead of delivered. Like Linux's, it
//! belongs to whoever reads or polls it: after `fork` the child reads its
//! own signals through the same file.

use alloc::{sync::Arc, vec::Vec};
use core::{
    fmt,
    sync::atomic::{AtomicU64, Ordering},
};

use abi::{Errno, Pod, Siginfo, SignalfdSiginfo};
use vfs::{FileOps, OpenFile, PollEvents, PollHead};

use crate::process::{
    current,
    signal::{self, Restart, SI_TIMER, UNBLOCKABLE},
};

pub struct SignalFd {
    /// The signals it reads, never `SIGKILL` or `SIGSTOP`.
    mask: AtomicU64,
}

impl SignalFd {
    pub fn new(mask: u64) -> Arc<SignalFd> {
        Arc::new(SignalFd {
            mask: AtomicU64::new(mask & !UNBLOCKABLE),
        })
    }

    pub fn set_mask(&self, mask: u64) {
        self.mask.store(mask & !UNBLOCKABLE, Ordering::Relaxed);
        current().process().signal_head().notify(PollEvents::IN);
    }

    pub fn mask(&self) -> u64 {
        self.mask.load(Ordering::Relaxed)
    }

    fn take(&self) -> Option<Siginfo> {
        signal::dequeue(!self.mask())
    }
}

/// The record of `info`, with the fields its kind of signal carries.
fn record(info: &Siginfo) -> SignalfdSiginfo {
    let mut out = SignalfdSiginfo::zeroed();
    out.ssi_signo = info.si_signo as u32;
    out.ssi_errno = info.si_errno;
    out.ssi_code = info.si_code;
    let [first, second, third, fourth, ..] = info._sifields;
    let of_file = (signal::POLL_IN..=signal::POLL_HUP).contains(&info.si_code)
        && !signal::has_own_codes(info.si_signo as u32);
    if of_file || info.si_code == signal::SI_SIGIO {
        out.ssi_band = first as u32;
        out.ssi_fd = second as i32;
        return out;
    }
    let fault = matches!(info.si_signo, 4 | 5 | 7 | 8 | 11) && info.si_code > 0;
    if fault {
        out.ssi_addr = first;
        return out;
    }
    if info.si_code == SI_TIMER {
        out.ssi_tid = first as u32;
        out.ssi_overrun = (first >> 32) as u32;
        out.ssi_int = second as i32;
        out.ssi_ptr = second;
        return out;
    }
    out.ssi_pid = first as u32;
    out.ssi_uid = (first >> 32) as u32;
    if info.si_signo == abi::Signal::SIGCHLD.0 as i32 && info.si_code > 0 {
        out.ssi_status = second as i32;
        out.ssi_utime = third;
        out.ssi_stime = fourth;
    } else {
        out.ssi_int = second as i32;
        out.ssi_ptr = second;
    }
    out
}

impl FileOps for SignalFd {
    fn read(&self, file: &OpenFile, buf: &mut [u8]) -> vfs::Result<usize> {
        const SIZE: usize = size_of::<SignalfdSiginfo>();
        if buf.len() < SIZE {
            return Err(Errno::EINVAL);
        }
        let first = match self.take() {
            Some(info) => info,
            None if file.nonblocking() => return Err(Errno::EAGAIN),
            None => current()
                .process()
                .signal_head()
                .clone()
                .wait(PollEvents::IN, None, Restart::Sys, || self.take())?
                .expect("an untimed wait ends with a value"),
        };
        buf[..SIZE].copy_from_slice(record(&first).as_bytes());
        let mut read = SIZE;
        while buf.len() - read >= SIZE {
            let Some(info) = self.take() else {
                break;
            };
            buf[read..read + SIZE].copy_from_slice(record(&info).as_bytes());
            read += SIZE;
        }
        Ok(read)
    }

    fn write(&self, _file: &OpenFile, _buf: &[u8]) -> vfs::Result<usize> {
        Err(Errno::EINVAL)
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        if signal::pending_set() & self.mask() != 0 {
            PollEvents::IN
        } else {
            PollEvents(0)
        }
    }

    /// The head of whoever polls, since the file reads the caller's
    /// signals.
    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        Some(current().process().signal_head().clone())
    }

    /// The current set of signals the descriptor can read.
    fn fdinfo(&self, out: &mut dyn fmt::Write) -> fmt::Result {
        writeln!(out, "sigmask:\t{:016x}", self.mask())
    }

    fn name(&self) -> Vec<u8> {
        b"anon_inode:[signalfd]".to_vec()
    }
}
