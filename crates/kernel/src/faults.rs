//! `/proc/<pid>/fail-nth`, `/proc/<pid>/make-it-fail` and
//! `/sys/kernel/debug/failslab`, with Linux's interface: has one request for
//! memory of a thread fail, to run what a system call does then. Only a kernel
//! built with the `kcov` feature has them. See docs/testing.md.
//!
//! The places that such a request can fail at name themselves with
//! `failing::may_fail`. They all have a way to go on without the memory. The
//! allocator that they ask is no such place, as it also serves requests that
//! the kernel cannot go on without.

use alloc::sync::Arc;

use abi::Errno;
use vfs::{Dev, DirEntry, FileType, Inode, Metadata, Result, SetAttr, WriteAt};

use crate::{
    fs::attributes::Attributes,
    mm::{stack::TASK_STACK_PAGES, PAGE_SIZE},
    sched,
};

pub(crate) const NAME: &[u8] = b"failslab";
const IGNORES_WAITING: &[u8] = b"ignore-gfp-wait";
pub(crate) const INO: u64 = 5;
const IGNORES_WAITING_INO: u64 = 6;

/// Has the marked places ask the running thread. Called once, when every CPU
/// has a task that runs.
pub(crate) fn init() {
    failing::ask(is_next);
}

/// Counts a request for memory of the running thread, and returns whether it
/// is to fail. What an interrupt handler asks for is not the thread's, and is
/// asked for on another stack.
fn is_next() -> bool {
    let here = 0u8;
    let here = &raw const here as usize;
    sched::with_current(|task| {
        let below = task.kernel_stack_top().wrapping_sub(here);
        below < TASK_STACK_PAGES * PAGE_SIZE && task.fail_nth.count()
    })
}

/// The directory in debugfs.
pub(crate) struct Directory(Attributes);

impl Directory {
    pub fn new() -> Self {
        Self(Attributes::new(0o755, 0, 0))
    }
}

impl Inode for Directory {
    fn metadata(&self) -> Metadata {
        self.0.metadata(INO, FileType::Directory, Dev::new(0, 0))
    }

    fn setattr(&self, attr: &SetAttr) -> Result<()> {
        self.0.set(attr)
    }

    fn lookup(&self, name: &[u8]) -> Result<Arc<dyn Inode>> {
        match name {
            IGNORES_WAITING => Ok(Arc::new(IgnoresWaiting(Attributes::new(0o600, 0, 0)))),
            _ => Err(Errno::ENOENT),
        }
    }

    fn readdir(&self, pos: u64, emit: &mut dyn FnMut(DirEntry<'_>) -> bool) -> Result<()> {
        if pos == 0 {
            emit(DirEntry {
                ino: IGNORES_WAITING_INO,
                file_type: FileType::Regular,
                name: IGNORES_WAITING,
                next: 1,
            });
        }
        Ok(())
    }
}

/// Whether requests that may wait for memory never fail. A fuzzer turns that
/// off before it asks for failures, and here it is always off.
struct IgnoresWaiting(Attributes);

impl Inode for IgnoresWaiting {
    fn metadata(&self) -> Metadata {
        self.0
            .metadata(IGNORES_WAITING_INO, FileType::Regular, Dev::new(0, 0))
    }

    fn setattr(&self, attr: &SetAttr) -> Result<()> {
        self.0.set(&SetAttr {
            size: None,
            ..*attr
        })
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let rest = b"N\n".get(offset as usize..).unwrap_or_default();
        let len = rest.len().min(buf.len());
        buf[..len].copy_from_slice(&rest[..len]);
        Ok(len)
    }

    fn write_at(&self, at: WriteAt, buf: &[u8]) -> Result<(usize, u64)> {
        match buf.trim_ascii() {
            b"N" | b"n" | b"0" => {}
            _ => return Err(Errno::EINVAL),
        }
        let offset = match at {
            WriteAt::Offset(offset) => offset,
            WriteAt::End => 0,
        };
        Ok((buf.len(), offset + buf.len() as u64))
    }
}
