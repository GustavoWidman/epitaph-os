//! Buffers in memory that comes from somewhere else and goes back there, such
//! as memory that a program sees.

use alloc::{boxed::Box, sync::Arc};
use core::{
    num::NonZeroU32,
    ptr::NonNull,
    sync::atomic::{AtomicU32, Ordering},
};

use super::{Buffer, Bytes, Header, FLAGS, OF_BLOCK};

/// How many shares the one who fills a block has to give away.
const SPARE: u32 = 1 << 20;

/// Where blocks come from.
pub trait Home: Send + Sync {
    /// Nobody has a share of `block` any more.
    fn take_back(self: Arc<Self>, block: Block);
}

/// The header of a block, which lives as long as that.
#[repr(C)]
struct Head {
    header: Header,
    index: u32,
    /// Where it goes after the last share.
    home: Option<Arc<dyn Home>>,
}

/// Memory for buffers, which nobody shares.
pub struct Block(NonNull<Head>);

// SAFETY: the memory is the block's alone, by the promise to `new`.
unsafe impl Send for Block {}
// SAFETY: as above, and a shared block can only be asked what it is.
unsafe impl Sync for Block {}

/// The rest of a block that is being filled, one buffer after the other.
pub struct Tail {
    head: NonNull<Head>,
    next: u32,
    /// Shares of the block that this has and no buffer does.
    spare: u32,
}

// SAFETY: what is behind `next` is the tail's alone.
unsafe impl Send for Tail {}

impl Block {
    /// The `capacity` bytes at `data`, which the block calls `index`.
    ///
    /// # Safety
    ///
    /// They are initialized, and nobody else writes to them until the block is
    /// dropped.
    pub unsafe fn new(data: NonNull<u8>, capacity: u32, index: u32) -> Block {
        assert!(capacity & FLAGS == 0);
        let head = Box::new(Head {
            header: Header::of(capacity | OF_BLOCK, data),
            index,
            home: None,
        });
        Block(NonNull::from(Box::leak(head)))
    }

    pub fn index(&self) -> u32 {
        // SAFETY: the head is the block's.
        unsafe { self.0.as_ref() }.index
    }

    /// Begins to fill it. It goes to `home` once it is full and everybody is
    /// done with what it was filled with.
    pub fn fill(self, home: Arc<dyn Home>) -> Tail {
        let mut head = self.0;
        core::mem::forget(self);
        // SAFETY: the head was the block's alone.
        unsafe {
            head.as_mut().home = Some(home);
            *head.as_mut().header.shares.get_mut() = SPARE;
        }
        Tail {
            head,
            next: 0,
            spare: SPARE,
        }
    }

    /// A share of the block, which counts as `count` of them. The block goes to
    /// `home` after all of these.
    pub fn lent(self, home: Arc<dyn Home>, count: NonZeroU32) -> Share {
        let mut head = self.0;
        core::mem::forget(self);
        // SAFETY: the head was the block's alone.
        unsafe {
            head.as_mut().home = Some(home);
            *head.as_mut().header.shares.get_mut() = count.get();
        }
        Share(head.cast())
    }

    /// # Safety
    ///
    /// `header` is that of a block, and nobody has a share of it.
    pub(super) unsafe fn go_home(header: NonNull<Header>) {
        let mut head = header.cast::<Head>();
        // SAFETY: the header is the first field, and there is nobody else.
        let home = unsafe { head.as_mut().home.take() };
        let block = Block(head);
        if let Some(home) = home {
            home.take_back(block);
        }
    }
}

impl Drop for Block {
    fn drop(&mut self) {
        // SAFETY: made by `new`, and the block is the last to have it.
        drop(unsafe { Box::from_raw(self.0.as_ptr()) });
    }
}

impl Tail {
    /// How many bytes are left.
    #[inline]
    pub fn room(&self) -> usize {
        // SAFETY: the spare shares keep the head.
        let capacity = unsafe { self.head.as_ref() }.header.capacity & !FLAGS;
        (capacity - self.next) as usize
    }

    /// A buffer for `capacity` bytes, or for as many as are left.
    #[inline]
    pub fn split(&mut self, capacity: usize) -> Option<Buffer> {
        let capacity = capacity.min(self.room()) as u32;
        if capacity == 0 || self.spare == 1 {
            return None;
        }
        let start = self.next;
        self.spare -= 1;
        self.next = start + capacity;
        let limit = self.next;
        // The next one begins in a cache line of its own.
        self.next = limit.next_multiple_of(64).min(limit + self.room() as u32);
        Some(Buffer {
            bytes: Bytes {
                buffer: Some(self.head.cast()),
                start,
                end: start,
            },
            limit,
        })
    }
}

impl Drop for Tail {
    fn drop(&mut self) {
        // SAFETY: the spare shares keep the head until here.
        unsafe {
            let shares: &AtomicU32 = &self.head.as_ref().header.shares;
            if shares.fetch_sub(self.spare, Ordering::AcqRel) == self.spare {
                Block::go_home(self.head.cast());
            }
        }
    }
}

impl Bytes {
    /// The index of the block that these are in, and where in it, if they are
    /// in one of `home`.
    #[inline]
    pub fn place_in(&self, home: *const ()) -> Option<(u32, u32)> {
        let header = self.buffer?;
        // SAFETY: a share keeps the header, which is that of a block if it
        // says so.
        unsafe {
            if header.as_ref().capacity & OF_BLOCK == 0 {
                return None;
            }
            let head = header.cast::<Head>().as_ref();
            let same = head
                .home
                .as_ref()
                .map(|home| Arc::as_ptr(home).cast::<()>())
                == Some(home);
            same.then_some((head.index, self.start))
        }
    }

    /// Splits these, which are in a block, in the share of that and where they
    /// are in it.
    pub fn into_share(self) -> (Share, core::ops::Range<u32>) {
        let header = self.buffer.expect("bytes of a block");
        let range = self.start..self.end;
        core::mem::forget(self);
        (Share(header), range)
    }
}

/// A share of a block, for whoever keeps track of what it is of.
pub struct Share(NonNull<Header>);

// SAFETY: as for `Bytes`.
unsafe impl Send for Share {}
// SAFETY: as for `Bytes`.
unsafe impl Sync for Share {}

impl Share {
    /// Another share. The caller's count of shares, rather than the block's,
    /// says how many are out.
    ///
    /// # Safety
    ///
    /// The caller has more than one share and gives up one for this.
    pub unsafe fn another(&self) -> Share {
        Share(self.0)
    }

    /// The bytes of the block at `range`.
    ///
    /// # Safety
    ///
    /// They do not change while anybody shares them.
    pub unsafe fn bytes(self, range: core::ops::Range<u32>) -> Bytes {
        let buffer = Some(self.0);
        core::mem::forget(self);
        Bytes {
            buffer,
            start: range.start,
            end: range.end,
        }
    }
}

impl Clone for Share {
    fn clone(&self) -> Share {
        let of_nothing = core::mem::ManuallyDrop::new(Bytes {
            buffer: Some(self.0),
            start: 0,
            end: 0,
        });
        core::mem::forget((*of_nothing).clone());
        Share(self.0)
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        drop(Bytes {
            buffer: Some(self.0),
            start: 0,
            end: 0,
        });
    }
}
