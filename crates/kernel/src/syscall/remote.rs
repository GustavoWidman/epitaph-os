//! Calls that reach into the memory of another process.

use alloc::{sync::Arc, vec, vec::Vec};

use abi::{Errno, Iovec};
use cred::Capability;

use super::{advice, fs::iovecs, pidfd, Result};
use crate::{
    mm::{user::AddressSpace, VirtAddr, PAGE_SIZE},
    process::{self, current, Mm, Pid, Process},
    uaccess,
};

/// How many bytes go through the kernel at once.
const CHUNK: usize = 16 * PAGE_SIZE;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// From the other process to the caller.
    Read,
    Write,
}

/// The memory of `process`, for a caller that could trace it.
fn memory_of(process: &Process) -> Result<Arc<Mm>> {
    if process.pid() != current().process().pid() {
        let caller = process::cred().for_access();
        if !process.may_be_inspected(&caller) {
            return Err(Errno::EPERM);
        }
    }
    process
        .with_threads(|threads| {
            let mut users = threads.iter().filter_map(|task| task.user());
            users.find_map(|thread| thread.live_mm())
        })
        .ok_or(Errno::ESRCH)
}

/// `process_vm_readv` and `process_vm_writev`: copies between the vectors
/// of the caller and those of `pid`, as far as both reach.
pub fn process_vm(
    pid: Pid,
    (local, local_count): (u64, u64),
    (remote, remote_count): (u64, u64),
    flags: u64,
    direction: Direction,
) -> Result {
    if flags != 0 {
        return Err(Errno::EINVAL);
    }
    let local = iovecs(local, local_count)?;
    let remote = iovecs(remote, remote_count)?;
    if local.iter().all(|vector| vector.iov_len == 0) {
        return Ok(0);
    }
    let pid = process::named(pid).ok_or(Errno::ESRCH)?;
    let process = process::find(pid)
        .or_else(|| process::find_thread_end(pid).map(|(process, _)| process))
        .ok_or(Errno::ESRCH)?;
    let mm = memory_of(&process)?;
    let (mut local, mut remote) = (Cursor::new(&local), Cursor::new(&remote));
    let mut buf = vec![0u8; CHUNK];
    let mut done = 0;
    while let (Some((here, room)), Some((there, rest))) = (local.next(), remote.next()) {
        let len = CHUNK.min(room.min(rest) as usize);
        let part = &mut buf[..len];
        let copied = match direction {
            Direction::Read => {
                let read = across(&mm, there, len, |space, at, range| {
                    space.copy_from_user(at, &mut part[range])
                });
                uaccess::copy_to_user_partial(here, &part[..read])
            }
            Direction::Write => {
                let read = uaccess::copy_from_user_partial(here, part);
                across(&mm, there, read, |space, at, range| {
                    space.copy_to_user(at, &part[range])
                })
            }
        };
        done += copied as u64;
        if copied < len {
            break;
        }
        local.advance(len as u64);
        remote.advance(len as u64);
    }
    match done {
        0 if remote.next().is_some() => Err(Errno::EFAULT),
        done => Ok(done),
    }
}

/// Copies `len` bytes at `start` of `mm` with `copy`, a page at a time, and
/// returns how many bytes it got to.
fn across(
    mm: &Mm,
    start: u64,
    len: usize,
    mut copy: impl FnMut(&mut AddressSpace, VirtAddr, core::ops::Range<usize>) -> Result<()>,
) -> usize {
    let mut done = 0;
    mm.with_faults(|space| {
        while done < len {
            let at = start + done as u64;
            let in_page = PAGE_SIZE - at as usize % PAGE_SIZE;
            let part = in_page.min(len - done);
            if copy(space, VirtAddr::new(at), done..done + part).is_err() {
                return;
            }
            done += part;
        }
    });
    done
}

/// A place in the bytes that vectors name.
struct Cursor<'a> {
    vectors: &'a [Iovec],
    /// How many bytes of the first vector are behind.
    behind: u64,
}

impl<'a> Cursor<'a> {
    fn new(vectors: &'a [Iovec]) -> Self {
        Cursor { vectors, behind: 0 }
    }

    /// The next address, and how many bytes follow it.
    fn next(&mut self) -> Option<(u64, u64)> {
        while let [vector, rest @ ..] = self.vectors {
            if self.behind < vector.iov_len {
                let left = vector.iov_len - self.behind;
                return Some((vector.iov_base.wrapping_add(self.behind), left));
            }
            (self.vectors, self.behind) = (rest, 0);
        }
        None
    }

    fn advance(&mut self, bytes: u64) {
        self.behind += bytes;
    }
}

/// `process_madvise`: advice about ranges of the process that a pidfd
/// names. Returns how many bytes it took it for.
pub fn process_madvise(fd: i32, vector: u64, count: u64, request: u32, flags: u32) -> Result {
    if flags != 0 {
        return Err(Errno::EINVAL);
    }
    let vectors: Vec<Iovec> = iovecs(vector, count)?;
    let process = pidfd::process_of(fd)?;
    let mm = memory_of(&process)?;
    if process.pid() != current().process().pid() {
        // Nothing that changes what the other process reads.
        if !advice::is_harmless(request) {
            return Err(Errno::EINVAL);
        }
        process::require(Capability::SysNice)?;
    }
    let mut done = 0;
    for vector in vectors {
        match advice::advise(&mm, vector.iov_base, vector.iov_len, request) {
            Ok(()) => done += vector.iov_len,
            Err(err) if done == 0 => return Err(err),
            Err(_) => break,
        }
    }
    Ok(done)
}
