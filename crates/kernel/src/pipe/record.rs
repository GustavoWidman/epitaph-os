//! Pipes in the record of the programs that the next kernel goes on with. Those
//! who wait at one make their calls again there.

use alloc::{collections::VecDeque, sync::Arc, vec::Vec};

use abi::{Errno, OpenFlags};
use handover::{
    parts::{self, Holder, Nameless, Waiting},
    waiting::Writer,
    Record, Why,
};
use vfs::{AccessMode, OpenFile, Path, SetAttr};

use super::{add_pages, address_of, end, End, Pipe, Ring, FIFOS, LARGEST_SIZE, PIPE_PAGES};
use crate::{
    fs::nameless::kept_pipe_inode,
    kexec::{memory::list_of, programs::refused},
    mm::PAGE_SIZE,
    poll::Head,
    process::Counted,
    sched::reschedule_if_needed,
    sync::IrqSpinLock,
};

/// How many ends to read from and to write to are open.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ends {
    pub readers: usize,
    pub writers: usize,
}

impl Ends {
    /// Counts the end that `file` is.
    pub fn add(&mut self, file: &OpenFile) {
        if let Some(end) = end(file) {
            self.readers += usize::from(end.access.readable());
            self.writers += usize::from(end.access.writable());
        }
    }
}

/// The pipe that `file` is an end of.
pub fn behind(file: &OpenFile) -> Option<Arc<Pipe>> {
    Some(end(file)?.pipe.clone())
}

/// The end that `file` is of the pipe with this number.
pub fn end_of(file: &OpenFile, pipe: u32) -> Option<parts::End> {
    let end = end(file)?;
    // Without `..`, as whoever adds a field has to see to it here.
    let End {
        pipe: _,
        // The flags of the file say it.
        access: _,
        alone_since,
    } = *end;
    Some(parts::End { pipe, alone_since })
}

impl Pipe {
    /// The pipe, whose bytes it adds to `waiting`. Programs have these ends of
    /// it open, and if there is another one the kernel uses the pipe for itself.
    pub fn recorded(
        &self,
        number: u32,
        ends: Ends,
        waiting: &mut Vec<Waiting>,
    ) -> Result<parts::Pipe, Errno> {
        // Without `..`, as whoever adds a field has to see to it here.
        let Self {
            ring,
            counted,
            inode,
            // For those that wait.
            head: _,
        } = self;
        let meta = inode.metadata();
        let file = Nameless {
            inode: inode.ino,
            user: meta.uid,
            group: meta.gid,
            mode: inode.perm(),
        };
        let (left, own_ends, claimed) = {
            let ring = ring.lock();
            let Ring {
                size,
                len,
                claimed,
                readers,
                writers,
                writers_ever,
                readers_ever,
                // Where the bytes are, which are copied from pages of programs
                // too: what those store there later is not in the pipe.
                pages: _,
                head: _,
                reached: _,
                first: _,
                lent: _,
                // They have some of what is claimed.
                claimed_pieces: _,
            } = *ring;
            let left = parts::Pipe {
                number,
                file,
                counts_for: counted.lock().uid(),
                size: size as u64,
                waiting: len as u64,
                readers_ever,
                writers_ever,
            };
            (left, Ends { readers, writers }, claimed)
        };
        if own_ends != ends {
            return Err(refused(&"a pipe that the kernel uses itself"));
        }
        if claimed != 0 {
            return Err(refused(&"bytes on their way out of a pipe"));
        }
        let mut writer = Writer::new(waiting, Holder::pipe(number));
        let mut copy = list_of(PAGE_SIZE)?;
        let mut done = 0;
        while done < left.waiting as usize {
            copy.clear();
            // A page at a time, and what asks for memory after that, as
            // interrupts wait for the lock.
            {
                let ring = ring.lock();
                let count = ring.len.saturating_sub(done).min(PAGE_SIZE);
                copy.resize(count, 0);
                ring.peek_after(done, &mut copy);
            }
            if copy.is_empty() {
                return Err(Errno::EAGAIN);
            }
            writer.add(&copy).map_err(|_| Errno::ENOMEM)?;
            done += copy.len();
            reschedule_if_needed();
        }
        Ok(left)
    }

    /// The size of the pipe `left`.
    pub fn size_again(left: &parts::Pipe) -> Result<usize, Why> {
        match left.size {
            size if size > LARGEST_SIZE as u64 => Err(Why::Value("a size that no pipe has")),
            size => Ok(size as usize),
        }
    }

    /// The pipe `left`, whose bytes are in `record`. No end of it is open.
    pub fn arrived(left: &parts::Pipe, record: &Record) -> Result<Arc<Self>, Why> {
        // Without `..`, as whoever adds a field has to see to it here.
        let parts::Pipe {
            number,
            file,
            counts_for,
            // It is read below.
            size: _,
            waiting,
            readers_ever,
            writers_ever,
        } = left;
        let Nameless {
            inode,
            user,
            group,
            mode,
        } = *file;
        let (size, len) = (Self::size_again(left)?, *waiting as usize);
        let mut pages = Vec::new();
        add_pages(&mut pages, len.div_ceil(PAGE_SIZE)).map_err(|_| Why::NoMemory)?;
        let mut bytes = record.waiting_in(&Holder::pipe(*number));
        for (place, page) in pages.iter_mut().enumerate() {
            let count = (len - place * PAGE_SIZE).min(PAGE_SIZE);
            bytes.take(&mut page[..count])?;
        }
        let own = kept_pipe_inode(inode, mode);
        own.setattr(&SetAttr {
            uid: Some(user),
            gid: Some(group),
            ..SetAttr::default()
        })
        .map_err(|_| Why::Value("an owner that no pipe has"))?;
        Ok(Arc::new(Self {
            counted: IrqSpinLock::new(counted(*counts_for, size)?),
            inode: own,
            ring: IrqSpinLock::new(Ring {
                reached: pages.len(),
                pages,
                size,
                head: 0,
                len,
                first: 0,
                lent: VecDeque::new(),
                claimed_pieces: 0,
                claimed: 0,
                readers: 0,
                writers: 0,
                writers_ever: *writers_ever,
                readers_ever: *readers_ever,
            }),
            head: Arc::new(Head::new()),
        }))
    }

    /// Has whoever opens the FIFO at `path` get this pipe, which has a file
    /// there.
    pub fn is_of(self: &Arc<Self>, path: &Path) {
        let mut fifos = FIFOS.lock();
        fifos.insert(address_of(path), Arc::downgrade(self));
    }

    /// The end `left` of the pipe, for a file with these `flags`. It was
    /// counted when it was opened.
    pub fn end_again(
        self: &Arc<Self>,
        left: &parts::End,
        flags: OpenFlags,
    ) -> Result<Arc<End>, Why> {
        let parts::End {
            pipe: _,
            alone_since,
        } = *left;
        let access = AccessMode::from_flags(flags);
        let access = access.map_err(|_| Why::Value("an end of no kind"))?;
        {
            let mut ring = self.ring.lock();
            ring.readers += usize::from(access.readable());
            ring.writers += usize::from(access.writable());
        }
        Ok(Arc::new(End {
            pipe: self.clone(),
            access,
            alone_since,
        }))
    }
}

/// Counts `size` bytes for `user`, who had them before, whatever the limit.
fn counted(user: u32, size: usize) -> Result<Counted, Why> {
    let pages = (size / PAGE_SIZE) as u64;
    let counted = PIPE_PAGES.add(user, pages, u64::MAX);
    counted.ok_or(Why::Value("more pages than there are"))
}
