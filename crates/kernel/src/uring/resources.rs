//! What a program registers with a ring to name it by a number: files and
//! buffers.

use alloc::{
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    ops::{Deref, Range},
    sync::atomic::{AtomicU64, Ordering},
};

use abi::{uring::*, Errno, Iovec};
use uring::slots::Slots;
use vfs::{FdTable, OpenFile};

use super::{completion::Completion, is_ring, Result, Ring, Room};
use crate::{
    process::{self, current, Mm},
    uaccess,
};

/// The most files and buffers a ring has.
pub(super) const MAX_FILES: u32 = 1 << 20;
pub(super) const MAX_BUFFERS: u32 = 1 << 14;
/// The longest registered buffer.
const LONGEST: u64 = 1 << 30;

/// A registered file or buffer. The ring and the requests that use it hold
/// it, and the last to let go of it posts its tag.
pub(super) struct Node<T> {
    pub value: T,
    tag: AtomicU64,
    ring: Weak<Ring>,
}

impl<T> Node<T> {
    pub fn new(ring: &Arc<Ring>, value: T, tag: u64) -> Arc<Node<T>> {
        Arc::new(Node {
            value,
            tag: AtomicU64::new(tag),
            ring: Arc::downgrade(ring),
        })
    }

    /// Posts no tag in the end.
    pub fn silence(&self) {
        self.tag.store(0, Ordering::Relaxed);
    }
}

impl<T> Drop for Node<T> {
    fn drop(&mut self) {
        let user_data = *self.tag.get_mut();
        if user_data == 0 {
            return;
        }
        if let Some(ring) = self.ring.upgrade() {
            let is_posted = ring.post_extra(Completion {
                user_data,
                res: 0,
                flags: 0,
            });
            match is_posted {
                true => ring.announce(false),
                false => ring.count_lost(),
            }
        }
    }
}

type Slot<T> = Option<Arc<Node<T>>>;

pub(super) struct Table<T> {
    nodes: Vec<Slot<T>>,
    slots: Slots,
    _room: Option<Room>,
}

impl<T> Table<T> {
    pub fn new() -> Table<T> {
        Table {
            nodes: Vec::new(),
            slots: Slots::default(),
            _room: None,
        }
    }

    /// A table of `nodes`, which are counted in `room`.
    pub fn of(nodes: Vec<Slot<T>>, room: Room) -> Table<T> {
        let mut slots = Slots::new(nodes.len() as u32);
        for (at, _) in (0..).zip(&nodes).filter(|(_, node)| node.is_some()) {
            slots.fill(at);
        }
        Table {
            nodes,
            slots,
            _room: Some(room),
        }
    }

    pub fn len(&self) -> u32 {
        self.nodes.len() as u32
    }

    /// Takes everything out, for the caller to drop once it holds no lock.
    pub fn clear(&mut self) -> Table<T> {
        core::mem::replace(self, Table::new())
    }

    pub fn get(&self, at: u32) -> Slot<T> {
        self.nodes.get(at as usize)?.clone()
    }

    /// Puts `node` at `at`, and returns what was there. The caller keeps one
    /// without a place, whose end may wait, until it holds no lock.
    pub fn put(&mut self, at: u32, node: &Slot<T>) -> Result<Slot<T>> {
        let slot = self.nodes.get_mut(at as usize).ok_or(Errno::EINVAL)?;
        let old = core::mem::replace(slot, node.clone());
        match (slot.is_some(), old.is_some()) {
            (true, _) => self.slots.fill(at),
            (false, true) => self.slots.empty(at),
            (false, false) => {}
        }
        Ok(old)
    }

    /// Puts `node` in a free slot and returns which; `ENFILE` without one,
    /// where the caller keeps it as with [`Table::put`].
    pub fn add(&mut self, node: &Arc<Node<T>>) -> Result<u32> {
        let at = self.slots.find().ok_or(Errno::ENFILE)?;
        self.nodes[at as usize] = Some(node.clone());
        self.slots.fill(at);
        Ok(at)
    }

    /// Gives out only the slots in `range` from here on.
    pub fn set_range(&mut self, range: Range<u32>) -> Result<()> {
        match self.slots.set_range(range) {
            true => Ok(()),
            false => Err(Errno::EINVAL),
        }
    }
}

/// The open file of a request, by a descriptor or registered.
pub(super) enum FileRef {
    Own(Arc<OpenFile>),
    Registered(Arc<Node<Arc<OpenFile>>>),
}

impl FileRef {
    pub fn id(&self) -> usize {
        Arc::as_ptr(self) as usize
    }
}

impl Deref for FileRef {
    type Target = Arc<OpenFile>;

    fn deref(&self) -> &Arc<OpenFile> {
        match self {
            FileRef::Own(file) => file,
            FileRef::Registered(node) => &node.value,
        }
    }
}

/// Where an operation puts a file that it opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Place {
    /// At a descriptor of the process.
    Descriptor,
    /// Among the registered files, at any free slot.
    Any,
    At(u32),
}

impl Place {
    /// As the `file_index` of an entry says it.
    pub fn from_raw(raw: u32) -> Place {
        match raw {
            0 => Place::Descriptor,
            IORING_FILE_INDEX_ALLOC => Place::Any,
            at => Place::At(at - 1),
        }
    }
}

impl Ring {
    /// The file `fd`, which is registered if `is_fixed`.
    pub(super) fn file(&self, fd: i32, is_fixed: bool) -> Result<FileRef> {
        self.file_among(&current().thread().files(), fd, is_fixed)
    }

    /// [`Ring::file`], where `files` are those of the calling thread.
    pub(super) fn file_among(&self, files: &FdTable, fd: i32, is_fixed: bool) -> Result<FileRef> {
        let file = match is_fixed {
            true => {
                let found = self.files.lock().get(fd as u32);
                FileRef::Registered(found.ok_or(Errno::EBADF)?)
            }
            false => FileRef::Own(files.get(fd)?),
        };
        process::passes_gate_with(&file);
        Ok(file)
    }

    /// [`Ring::install_with`] for a file that is there.
    pub(super) fn install(
        self: &Arc<Self>,
        file: Arc<OpenFile>,
        place: Place,
        closes_on_exec: bool,
    ) -> Result {
        self.install_with(place, closes_on_exec, || Ok(file))
    }

    /// Puts the file that `open` makes where `place` says, and returns its
    /// descriptor, the slot it was given, or 0 for a slot that the program
    /// chose. Without a free descriptor it makes none.
    pub(super) fn install_with(
        self: &Arc<Self>,
        place: Place,
        closes_on_exec: bool,
        open: impl FnOnce() -> Result<Arc<OpenFile>>,
    ) -> Result {
        match place {
            Place::Descriptor => {
                let fd = process::install_with(closes_on_exec, open)?;
                Ok(fd as u64)
            }
            Place::Any => {
                let node = self.registered(open()?, 0)?;
                let slot = self.files.lock().add(&node)?;
                Ok(slot.into())
            }
            Place::At(at) => {
                if self.files.lock().len() == 0 {
                    return Err(Errno::ENXIO);
                }
                let node = Some(self.registered(open()?, 0)?);
                let old = self.files.lock().put(at, &node)?;
                drop(old);
                Ok(0)
            }
        }
    }

    /// `file`, registered. A ring among the files of a ring would keep both
    /// for good.
    pub(super) fn registered(
        self: &Arc<Self>,
        file: Arc<OpenFile>,
        tag: u64,
    ) -> Result<Arc<Node<Arc<OpenFile>>>> {
        match is_ring(&file) {
            true => Err(Errno::EBADF),
            false => Ok(Node::new(self, file, tag)),
        }
    }

    /// Empties slot `at` of the registered files.
    pub(super) fn close_registered(&self, at: u32) -> Result {
        let old = {
            let mut files = self.files.lock();
            match files.len() {
                0 => return Err(Errno::ENXIO),
                _ => files.put(at, &None)?,
            }
        };
        old.map(|_| 0).ok_or(Errno::EBADF)
    }
}

/// A part of a program's memory that it registered, which nothing pins: what
/// is not there when a request uses it comes as it does for any other.
pub(super) struct Buffer {
    range: Range<u64>,
    mm: Weak<Mm>,
}

impl Buffer {
    /// What `vector` names; `None` for an empty slot.
    pub fn new(vector: Iovec) -> Result<Option<Buffer>> {
        let Iovec { iov_base, iov_len } = vector;
        if iov_base == 0 {
            return match iov_len {
                0 => Ok(None),
                _ => Err(Errno::EFAULT),
            };
        }
        if iov_len == 0 || iov_len > LONGEST {
            return Err(Errno::EFAULT);
        }
        let end = iov_base.checked_add(iov_len).ok_or(Errno::EOVERFLOW)?;
        // A request that finds no memory here fails by itself, but a program
        // expects to hear of it at once.
        for at in [iov_base, end - 1] {
            uaccess::read::<u8>(at)?;
        }
        Ok(Some(Buffer {
            range: iov_base..end,
            mm: Arc::downgrade(&current().thread().mm()),
        }))
    }

    /// The same memory, for another ring.
    pub fn again(&self) -> Buffer {
        Buffer {
            range: self.range.clone(),
            mm: self.mm.clone(),
        }
    }

    /// `EFAULT` unless `vector` lies in it, and it is the calling thread's
    /// memory.
    pub fn check(&self, vector: &Iovec) -> Result<()> {
        let end = vector.iov_base.checked_add(vector.iov_len);
        let is_inside = vector.iov_base >= self.range.start
            && end.is_some_and(|end| end <= self.range.end)
            && core::ptr::eq(self.mm.as_ptr(), Arc::as_ptr(&current().thread().mm()));
        match is_inside {
            true => Ok(()),
            false => Err(Errno::EFAULT),
        }
    }
}
