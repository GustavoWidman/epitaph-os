//! Memory that a program may read and the kernel fills: what arrives for the
//! program's connections lies in it from the moment somebody sends it.

use alloc::{
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    num::NonZeroU32,
    ops::Range,
    ptr::NonNull,
    sync::atomic::{AtomicBool, Ordering},
};

use abi::{native::BLOCK, Errno};
use buffer::{Block, Buffer, Home, Share, Tail};
use cgroup::memory::Kind;
use vfs::Serial;

use crate::{
    cgroup::memory,
    kexec::memory::{list_of, make_room, push},
    mm::{
        frame::{self, Purpose},
        user::{Fault, MemoryObject},
        PhysAddr, PAGE_SIZE,
    },
    percpu,
    sync::IrqSpinLock,
};

const ORDER: usize = (BLOCK / PAGE_SIZE).ilog2() as usize;
pub const PAGES: u64 = 1 << ORDER;
const TAILS: usize = 8;
/// How many blocks nobody needs stay for who needs them next.
const SPARE: usize = 8;
/// How many blocks only the queue takes, to copy what arrived elsewhere. What
/// others fill may be behind that in a connection, and what the program sent
/// on may be so in a connection of another queue that waits for this one.
/// Without these, both could wait for the other's memory.
const KEPT: usize = 2;

/// Keeps what different CPUs write in different cache lines.
#[repr(align(128))]
struct Apart<T>(T);

pub struct Pool {
    me: Weak<Pool>,
    /// The most blocks that it may have.
    most: usize,
    free: Apart<IrqSpinLock<Free>>,
    /// The block that each CPU fills.
    tails: [Apart<IrqSpinLock<Option<Tail>>>; TAILS],
    /// Somebody found no block.
    is_short: AtomicBool,
    is_closed: AtomicBool,
    serial: Serial,
}

struct Free {
    most: usize,
    /// The first frame of each block; zero for one without memory. There are
    /// only those that were needed at some time.
    rows: Vec<u64>,
    /// Blocks that are to be filled. There is room for all in `rows`. The last is the one that was read last,
    /// which a CPU still has in its cache.
    blocks: Vec<Block>,
    /// The fewest there were since [`Pool::trim`] looked.
    least: usize,
    /// Those in `rows` without memory.
    empty: Vec<u32>,
}

impl Pool {
    /// A pool that may have up to `blocks` of them.
    pub fn new(blocks: usize) -> Arc<Pool> {
        Pool::with(Free::up_to(blocks))
    }

    /// A pool that may have up to `blocks` of them and has `some` already,
    /// whose first frames these are, by their places, which rise. It takes over
    /// the frames. Programs have something of each of these blocks, and
    /// [`Pool::lend_again`] says how much.
    pub fn arrived(
        blocks: usize,
        some: impl Iterator<Item = (u32, PhysAddr)>,
    ) -> Result<Arc<Pool>, Errno> {
        let mut free = Free::up_to(blocks);
        for (index, first) in some {
            for gap in free.rows.len() as u32..index {
                push(&mut free.rows, 0)?;
                push(&mut free.empty, gap)?;
            }
            push(&mut free.rows, first.as_u64())?;
            push(&mut free.blocks, block_again(first, index)?)?;
        }
        let room = free.rows.len() - free.blocks.len();
        make_room(&mut free.blocks, room)?;
        Ok(Pool::with(free))
    }

    fn with(free: Free) -> Arc<Pool> {
        Arc::new_cyclic(|me| Pool {
            me: me.clone(),
            most: free.most,
            free: Apart(IrqSpinLock::new(free)),
            tails: [const { Apart(IrqSpinLock::new(None)) }; TAILS],
            is_short: AtomicBool::new(false),
            is_closed: AtomicBool::new(false),
            serial: Serial::new(),
        })
    }

    /// Shares of all blocks of a pool that has [arrived](Pool::arrived), in
    /// their order. Each counts as many as `counts` says of that block.
    pub fn lend_again(
        self: &Arc<Self>,
        counts: impl ExactSizeIterator<Item = NonZeroU32>,
    ) -> Result<Vec<Share>, Errno> {
        let mut blocks = list_of(counts.len())?;
        let mut shares = list_of(counts.len())?;
        {
            let mut free = self.free.0.lock();
            if free.blocks.len() != counts.len() {
                return Err(Errno::EINVAL);
            }
            blocks.append(&mut free.blocks);
        }
        let lent = blocks.into_iter().zip(counts);
        shares.extend(lent.map(|(block, count)| block.lent(self.clone(), count)));
        Ok(shares)
    }

    pub fn len(&self) -> usize {
        self.most * BLOCK
    }

    pub fn blocks(&self) -> usize {
        self.most
    }

    /// Gets memory for another block, which the calling process pays for.
    /// `false` if there is none, or the pool has all that it may have.
    pub fn grow(&self) -> bool {
        let Some(index) = self.free.0.lock().place() else {
            return false;
        };
        let made = make(index);
        let mut free = self.free.0.lock();
        let Some((first, block)) = made else {
            free.empty.push(index);
            return false;
        };
        free.rows[index as usize] = first.as_u64();
        free.blocks.push(block);
        true
    }

    /// Gets more memory if there was too little.
    pub fn keep_up(&self) {
        if self.is_short.load(Ordering::Relaxed) && self.is_short.swap(false, Ordering::Relaxed) {
            let made = self.free.0.lock().made();
            for _ in 0..(made / 4).clamp(1, 16) {
                if !self.grow() {
                    break;
                }
            }
        }
    }

    /// Room for `len` bytes, or for as many as a block has, for who sends to
    /// the queue.
    pub fn buffer(&self, len: usize) -> Option<Buffer> {
        let len = len.min(BLOCK);
        let place = &self.tails[percpu::this().id % TAILS].0;
        if let Some(tail) = place.lock().as_mut().filter(|tail| tail.room() >= len) {
            return tail.split(len);
        }
        if self.is_closed.load(Ordering::Acquire) {
            return None;
        }
        let Some(block) = self.free.0.lock().take(KEPT) else {
            self.is_short.store(true, Ordering::Relaxed);
            return None;
        };
        let mut tail = block.fill(self.me.upgrade()?);
        let buffer = tail.split(len);
        let old = keep_larger(&mut place.lock(), tail);
        drop(old);
        if self.is_closed.load(Ordering::SeqCst) {
            // It may have let go of the tails before there was this one.
            self.let_go();
        }
        buffer
    }

    /// [`Pool::buffer`] for the queue, which fills `own` and has the last
    /// blocks to itself.
    pub fn buffer_in(&self, own: &mut Option<Tail>, len: usize) -> Option<Buffer> {
        let len = len.min(BLOCK);
        if let Some(tail) = own.as_mut().filter(|tail| tail.room() >= len) {
            return tail.split(len);
        }
        let block = loop {
            let block = self.free.0.lock().take(0);
            // Somebody else may take the new one.
            if block.is_some() || !self.grow() {
                break block?;
            }
        };
        let mut tail = block.fill(self.me.upgrade()?);
        let buffer = tail.split(len);
        drop(keep_larger(own, tail));
        buffer
    }

    /// Whether the queue is down to the blocks that only it takes. What the
    /// program sends on must not stay in those.
    pub fn is_low(&self) -> bool {
        self.free.0.lock().left() < KEPT
    }

    /// The blocks that nobody needed since the last time. Their memory goes
    /// back once `forget` has unmapped them.
    pub fn trim(&self, forget: impl FnOnce(&[Range<u64>])) {
        let mut idle: Vec<Block> = {
            let mut free = self.free.0.lock();
            let count = free.least.saturating_sub(SPARE);
            free.least = free.blocks.len() - count;
            free.blocks.drain(..count).collect()
        };
        if idle.is_empty() {
            return;
        }
        idle.sort_unstable_by_key(Block::index);
        let mut ranges: Vec<Range<u64>> = Vec::new();
        let mut rows = Vec::with_capacity(idle.len());
        for block in &idle {
            let row = core::mem::take(&mut self.free.0.lock().rows[block.index() as usize]);
            rows.push(PhysAddr::new(row));
            let start = u64::from(block.index()) * PAGES;
            match ranges.last_mut().filter(|last| last.end == start) {
                Some(last) => last.end += PAGES,
                None => ranges.push(start..start + PAGES),
            }
        }
        forget(&ranges);
        rows.into_iter().for_each(put_row);
        let places = idle.iter().map(Block::index);
        self.free.0.lock().empty.extend(places);
    }

    /// Whether [`Pool::trim`] may have something to do, now or later.
    pub fn is_large(&self) -> bool {
        self.free.0.lock().blocks.len() > SPARE
    }

    /// Nobody reads what arrives any more.
    pub fn close(&self) {
        self.is_closed.store(true, Ordering::SeqCst);
        self.let_go();
    }

    fn let_go(&self) {
        for tail in &self.tails {
            let tail = tail.0.lock().take();
            drop(tail);
        }
    }
}

impl Free {
    /// None of up to `most` blocks.
    fn up_to(most: usize) -> Free {
        Free {
            most,
            rows: Vec::new(),
            blocks: Vec::new(),
            least: 0,
            empty: Vec::new(),
        }
    }

    /// How many blocks have memory.
    fn made(&self) -> usize {
        self.rows.len() - self.empty.len()
    }

    /// How many blocks there are to fill, or could be.
    fn left(&self) -> usize {
        self.blocks.len() + self.most - self.made()
    }

    /// A place for another block, if there may be one.
    fn place(&mut self) -> Option<u32> {
        if let Some(index) = self.empty.pop() {
            return Some(index);
        }
        let index = self.rows.len();
        if index == self.most {
            return None;
        }
        self.rows.push(0);
        // Blocks come back from where nothing can be allocated.
        self.blocks.reserve(self.rows.len() - self.blocks.len());
        Some(index as u32)
    }

    /// The first frame of the block that page `index` is in.
    fn row(&self, index: u64) -> Option<u64> {
        let row = self.rows.get((index / PAGES) as usize).copied();
        row.filter(|&first| first != 0)
    }

    /// A block, if more than `kept` are left.
    fn take(&mut self, kept: usize) -> Option<Block> {
        if self.left() <= kept {
            return None;
        }
        let block = self.blocks.pop();
        self.least = self.least.min(self.blocks.len());
        block
    }
}

/// Goes on with whichever of `place` and `tail` has more room, and returns the
/// other.
fn keep_larger(place: &mut Option<Tail>, tail: Tail) -> Option<Tail> {
    match place {
        Some(other) if other.room() >= tail.room() => Some(tail),
        _ => place.replace(tail),
    }
}

/// The memory of a block and the block.
fn make(index: u32) -> Option<(PhysAddr, Block)> {
    let first = frame::alloc_row(ORDER, Purpose::Contents)?;
    if !memory::charge_row(first, PAGES as u32, Kind::Shared) {
        put_row(first);
        return None;
    }
    let data = NonNull::new(first.to_virt().as_ptr::<u8>())?;
    // SAFETY: the frames are new, and the caller's alone.
    unsafe { data.write_bytes(0, BLOCK) };
    // SAFETY: the frames are zeroed and the pool's until the block is gone,
    // and programs only get to read them.
    let block = unsafe { Block::new(data, BLOCK as u32, index) };
    Some((first, block))
}

/// Block `index`, whose memory at `first` is that of one of the last kernel's.
fn block_again(first: PhysAddr, index: u32) -> Result<Block, Errno> {
    let data = NonNull::new(first.to_virt().as_ptr::<u8>()).ok_or(Errno::EFAULT)?;
    // SAFETY: the frames are in a row and full of bytes, zeroes or what the
    // last kernel put there. The pool has the only reference to them that is
    // not of a program's mapping, until the block is gone, and programs only
    // get to read them.
    Ok(unsafe { Block::new(data, BLOCK as u32, index) })
}

fn put_row(first: PhysAddr) {
    for page in 0..PAGES {
        frame::put_frames(PhysAddr::new(first.as_u64() + page * PAGE_SIZE as u64));
    }
}

impl Home for Pool {
    fn take_back(self: Arc<Self>, block: Block) {
        self.free.0.lock().blocks.push(block);
    }
}

impl MemoryObject for Pool {
    fn serial(&self) -> u64 {
        self.serial.get()
    }

    fn pool(&self) -> Option<&Pool> {
        Some(self)
    }

    fn frame(&self, index: u64, _create: bool) -> Result<PhysAddr, Fault> {
        // Held until there is the reference, so that `trim` does not give the
        // page back before that.
        let free = self.free.0.lock();
        let first = free.row(index).ok_or(Fault::Bus)?;
        let page = PhysAddr::new(first + index % PAGES * PAGE_SIZE as u64);
        frame::page_info(page).get();
        Ok(page)
    }

    fn frames_in(&self, range: Range<u64>, visit: &mut dyn FnMut(u64, PhysAddr)) {
        let free = self.free.0.lock();
        for index in range.start..range.end.min(free.rows.len() as u64 * PAGES) {
            if let Some(first) = free.row(index) {
                let page = first + index % PAGES * PAGE_SIZE as u64;
                visit(index, PhysAddr::new(page));
            }
        }
    }

    /// Only the kernel writes there: what lies in a block may be on its way to
    /// somebody else.
    fn writable(&self) -> bool {
        false
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        let mut free = self.free.0.lock();
        for row in free.rows.drain(..).filter(|&first| first != 0) {
            put_row(PhysAddr::new(row));
        }
    }
}
