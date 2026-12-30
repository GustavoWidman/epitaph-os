//! Buffers that one owner fills and any number may share after that, such as
//! what a program writes to a socket.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

mod block;

pub use block::{Block, Home, Share, Tail};

use alloc::{
    alloc::{alloc, dealloc, handle_alloc_error},
    vec::Vec,
};
use core::{
    alloc::Layout,
    fmt,
    mem::ManuallyDrop,
    ops::{Deref, DerefMut, Range},
    ptr::NonNull,
    slice,
    sync::atomic::{AtomicU32, Ordering},
};

/// The largest allocation that has the bytes behind its header. Larger ones
/// would not be a whole number of pages, which the kernel's allocator rounds
/// them to.
const LARGEST_WHOLE: usize = 3072;

type Alloc = unsafe fn(Layout) -> *mut u8;

#[cfg(target_os = "none")]
unsafe extern "Rust" {
    /// The kernel's `alloc` for who can go on without: null if only the memory
    /// is left that the kernel keeps for who cannot.
    fn alloc_if_spare(layout: Layout) -> *mut u8;
}
#[cfg(not(target_os = "none"))]
use alloc as alloc_if_spare;

/// In a header's capacity: the header and the bytes go back to their [`Home`].
const OF_BLOCK: u32 = 1 << 31;
/// In a header's capacity: the bytes are in the header's own allocation, right
/// behind it. An allocation of theirs may happen to begin there as well, so
/// their address does not tell.
const BEHIND: u32 = 1 << 30;
const FLAGS: u32 = OF_BLOCK | BEHIND;
/// More shares than there is memory for. One more ends the machine before the
/// count starts again at zero.
const MOST_SHARES: u32 = u32::MAX / 2;

/// What is at the start of a buffer.
struct Header {
    shares: AtomicU32,
    /// With those of [`FLAGS`] that hold for the buffer.
    capacity: u32,
    /// The first byte, which is behind this or in an allocation of its own.
    data: NonNull<u8>,
}

/// A slice of a buffer that others may share. A clone takes a share and
/// copies nothing.
#[derive(Default)]
pub struct Bytes {
    /// `None` for no bytes.
    ///
    /// The bytes of it before `end` are initialized, and those of `range()`
    /// do not change while there is another share.
    buffer: Option<NonNull<Header>>,
    start: u32,
    end: u32,
}

/// Bytes that are being put together. Nobody shares them.
pub struct Buffer {
    /// Others may have shares of the rest of the buffer, not of what is
    /// between the start of these and `limit`.
    bytes: Bytes,
    limit: u32,
}

// SAFETY: the bytes do not change while they are shared, and the count of the
// shares is atomic.
unsafe impl Send for Bytes {}
// SAFETY: as above.
unsafe impl Sync for Bytes {}

impl Header {
    const SIZE: usize = size_of::<Header>();

    /// A buffer out of `alloc` for `capacity` bytes, which hold nothing yet.
    /// `None` if there is no memory for it.
    fn new(capacity: usize, alloc: Alloc) -> Option<NonNull<Header>> {
        let size = u32::try_from(capacity).ok()?;
        if size & FLAGS != 0 {
            return None;
        }
        let whole = Self::whole(capacity);
        // SAFETY: the size of a header is not zero.
        let header = NonNull::new(unsafe { alloc(whole.unwrap_or(Layout::new::<Header>())) })?;
        let header = header.cast::<Header>();
        let (flags, data) = match whole {
            // SAFETY: the allocation goes on behind the header.
            Some(_) => (BEHIND, unsafe { header.add(1) }.cast()),
            // SAFETY: an empty buffer fits behind a header.
            None => match NonNull::new(unsafe { alloc(Self::apart(capacity)) }) {
                Some(data) => (0, data),
                None => {
                    // SAFETY: made above with this layout.
                    unsafe { dealloc(header.as_ptr().cast(), Layout::new::<Header>()) };
                    return None;
                }
            },
        };
        // SAFETY: the allocation has room for a header and is nobody else's.
        unsafe { header.write(Header::of(size | flags, data)) };
        Some(header)
    }

    fn of(capacity: u32, data: NonNull<u8>) -> Header {
        Header {
            shares: AtomicU32::new(1),
            capacity,
            data,
        }
    }

    /// The layout of a header with `capacity` bytes behind it, if a buffer of
    /// that many has them there.
    fn whole(capacity: usize) -> Option<Layout> {
        let size = Self::SIZE + capacity;
        let fits = capacity <= LARGEST_WHOLE - Self::SIZE;
        fits.then(|| Layout::from_size_align(size, align_of::<Header>()).expect("a small layout"))
    }

    /// The layout of `capacity` bytes apart from their header, that of a
    /// `Vec` as well.
    fn apart(capacity: usize) -> Layout {
        Layout::array::<u8>(capacity).expect("a capacity is less than 4 GiB")
    }

    /// # Safety
    ///
    /// `header` is a buffer that nobody has a share of any more.
    unsafe fn free(header: NonNull<Header>) {
        // SAFETY: the caller's promise.
        let Header { capacity, data, .. } = unsafe { header.read() };
        if capacity & OF_BLOCK != 0 {
            // SAFETY: only the header of a block says this, and the caller
            // had the last share of it.
            return unsafe { Block::go_home(header) };
        }
        let behind = capacity & BEHIND != 0;
        let capacity = (capacity & !FLAGS) as usize;
        // SAFETY: bytes behind the header came with it, in the layout that
        // `whole` has for their number, and others did not, in that of
        // `apart`.
        unsafe {
            let layout = match Self::whole(capacity).filter(|_| behind) {
                Some(whole) => whole,
                None => {
                    dealloc(data.as_ptr(), Self::apart(capacity));
                    Layout::new::<Header>()
                }
            };
            dealloc(header.as_ptr().cast(), layout);
        }
    }
}

impl Bytes {
    /// Takes over `data` without copying it.
    pub fn from_vec(data: Vec<u8>) -> Bytes {
        if data.is_empty() {
            return Bytes::default();
        }
        let mut data = ManuallyDrop::new(data);
        let end = data.len() as u32;
        let capacity = u32::try_from(data.capacity()).expect("a buffer of 4 GiB");
        assert!(capacity & FLAGS == 0, "a buffer of 1 GiB");
        let first = NonNull::new(data.as_mut_ptr()).expect("a vector has an address");
        let layout = Layout::new::<Header>();
        // SAFETY: the size of a header is not zero.
        let Some(header) = NonNull::new(unsafe { alloc(layout) }.cast::<Header>()) else {
            handle_alloc_error(layout)
        };
        // SAFETY: the allocation is for a header and is nobody else's.
        unsafe { header.write(Header::of(capacity, first)) };
        Bytes {
            buffer: Some(header),
            start: 0,
            end,
        }
    }

    pub fn copy_from(data: &[u8]) -> Bytes {
        let mut buffer = Buffer::new(data.len());
        buffer.extend(data);
        buffer.freeze()
    }

    /// [`Bytes::copy_from`], or `None` as [`Buffer::try_new`] says.
    pub fn try_copy_from(data: &[u8]) -> Option<Bytes> {
        let mut buffer = Buffer::try_new(data.len())?;
        buffer.extend(data);
        Some(buffer.freeze())
    }

    #[inline]
    pub fn len(&self) -> usize {
        (self.end - self.start) as usize
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.start == self.end
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        let Some(buffer) = self.buffer else {
            return &[];
        };
        // SAFETY: a share keeps the buffer, whose bytes before `end` are
        // initialized and do not change while this is borrowed.
        unsafe {
            let data = buffer.as_ref().data.add(self.start as usize);
            slice::from_raw_parts(data.as_ptr(), self.len())
        }
    }

    /// The bytes at `range` of this slice, sharing the buffer.
    #[inline]
    pub fn slice(&self, range: Range<usize>) -> Bytes {
        assert!(range.start <= range.end && range.end <= self.len());
        if range.start == range.end {
            return Bytes::default();
        }
        let mut part = self.clone();
        part.end = part.start + range.end as u32;
        part.start += range.start as u32;
        part
    }

    /// Drops the first `count` bytes.
    pub fn advance(&mut self, count: usize) {
        assert!(count <= self.len());
        self.start += count as u32;
        if self.start == self.end {
            *self = Bytes::default();
        }
    }

    /// Keeps the first `count` bytes.
    pub fn truncate(&mut self, count: usize) {
        if count < self.len() {
            self.end = self.start + count as u32;
        }
    }

    /// The bytes to write to, when nothing else refers to their buffer.
    pub fn unshared(&mut self) -> Option<&mut [u8]> {
        let buffer = self.buffer.filter(|_| self.is_unshared())?;
        // SAFETY: as in `as_slice`, and this is the only share.
        Some(unsafe {
            let data = buffer.as_ref().data.add(self.start as usize);
            slice::from_raw_parts_mut(data.as_ptr(), self.len())
        })
    }

    #[inline]
    fn is_unshared(&self) -> bool {
        // The last share that another one gave up comes before what this one
        // does with the buffer.
        // SAFETY: a share keeps the buffer.
        let shares =
            |buffer: NonNull<Header>| unsafe { &buffer.as_ref().shares }.load(Ordering::Acquire);
        self.buffer.is_some_and(|buffer| shares(buffer) == 1)
    }

    /// The size of the whole buffer, which these keep however few they are.
    #[inline]
    pub fn capacity(&self) -> usize {
        // SAFETY: a share keeps the buffer.
        let capacity = |buffer: NonNull<Header>| unsafe { buffer.as_ref().capacity };
        (self.buffer.map_or(0, capacity) & !FLAGS) as usize
    }

    /// Whether these and `other` are in the same buffer.
    #[inline]
    pub fn shares_with(&self, other: &Bytes) -> bool {
        self.buffer.is_some() && self.buffer == other.buffer
    }

    /// How many bytes fit behind these in the buffer.
    fn room(&self) -> usize {
        self.capacity() - self.end as usize
    }

    /// Appends as many bytes of `data` in place as the buffer has room for, if
    /// nothing else refers to it. Returns how many.
    pub fn append(&mut self, data: &[u8]) -> usize {
        if !self.is_unshared() {
            return 0;
        }
        let taken = data.len().min(self.room());
        // SAFETY: this is the only share, so what is behind `end` is free.
        unsafe { self.put(&data[..taken]) };
        taken
    }

    /// # Safety
    ///
    /// Nothing else refers to the buffer, and it has room for `data`.
    unsafe fn put(&mut self, data: &[u8]) {
        let Some(buffer) = self.buffer else {
            return debug_assert!(data.is_empty());
        };
        // SAFETY: the caller's promise.
        unsafe {
            let end = buffer.as_ref().data.add(self.end as usize);
            end.copy_from_nonoverlapping(NonNull::from(data).cast(), data.len());
        }
        self.end += data.len() as u32;
    }
}

impl Clone for Bytes {
    #[inline]
    fn clone(&self) -> Bytes {
        if let Some(buffer) = self.buffer {
            // SAFETY: a share keeps the buffer.
            let shares = unsafe { &buffer.as_ref().shares };
            let before = shares.fetch_add(1, Ordering::Relaxed);
            assert!(before < MOST_SHARES, "too many shares of a buffer");
        }
        Bytes { ..*self }
    }
}

impl Drop for Bytes {
    #[inline]
    fn drop(&mut self) {
        let Some(buffer) = self.buffer else {
            return;
        };
        // The last share need not write the count.
        // SAFETY: this share keeps the buffer up to the subtraction, and no
        // other is left to free it when this is the last.
        unsafe {
            if self.is_unshared() || buffer.as_ref().shares.fetch_sub(1, Ordering::AcqRel) == 1 {
                Header::free(buffer);
            }
        }
    }
}

impl Deref for Bytes {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl fmt::Debug for Bytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Bytes({})", self.len())
    }
}

impl PartialEq for Bytes {
    fn eq(&self, other: &Bytes) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Buffer {
    /// An empty buffer with room for `capacity` bytes.
    pub fn new(capacity: usize) -> Buffer {
        match Self::of(capacity, alloc) {
            Some(buffer) => buffer,
            None => handle_alloc_error(Header::apart(capacity)),
        }
    }

    /// [`Buffer::new`], or `None` if there is no memory at all. For what cannot
    /// come a second time, unlike a packet.
    pub fn new_or_none(capacity: usize) -> Option<Buffer> {
        Self::of(capacity, alloc)
    }

    /// [`Buffer::new`], or `None` if there is no memory for it but what the
    /// kernel keeps for who cannot go on without.
    pub fn try_new(capacity: usize) -> Option<Buffer> {
        Self::of(capacity, alloc_if_spare)
    }

    /// Room for `capacity` bytes, which a program has the kernel take, or
    /// `None` if there is none that a program may have.
    pub fn asked(capacity: usize) -> Option<Buffer> {
        Self::of(capacity, asked::alloc)
    }

    fn of(capacity: usize, alloc: Alloc) -> Option<Buffer> {
        let bytes = Bytes {
            buffer: match capacity {
                0 => None,
                _ => Some(Header::new(capacity, alloc)?),
            },
            start: 0,
            end: 0,
        };
        let limit = capacity as u32;
        Some(Buffer { bytes, limit })
    }

    /// How many more bytes fit.
    #[inline]
    pub fn room(&self) -> usize {
        (self.limit - self.bytes.end) as usize
    }

    /// Appends `data`, which must fit.
    pub fn extend(&mut self, data: &[u8]) {
        assert!(data.len() <= self.room(), "a buffer without room");
        // SAFETY: nobody shares it, and there is room.
        unsafe { self.bytes.put(data) }
    }

    /// Where the next byte goes. The [`Buffer::room`] bytes from there on are
    /// the caller's to write, who then says so with [`Buffer::wrote`].
    #[inline]
    pub fn end(&mut self) -> *mut u8 {
        match self.bytes.buffer {
            // SAFETY: `end` is at most the capacity.
            Some(buffer) => unsafe { buffer.as_ref().data.add(self.bytes.end as usize) }.as_ptr(),
            None => NonNull::dangling().as_ptr(),
        }
    }

    /// Appends the `count` bytes at [`Buffer::end`].
    ///
    /// # Safety
    ///
    /// They are initialized, and there was room for them.
    #[inline]
    pub unsafe fn wrote(&mut self, count: usize) {
        debug_assert!(count <= self.room());
        self.bytes.end += count as u32;
    }

    /// Drops the bytes and keeps their room.
    #[inline]
    pub fn clear(&mut self) {
        self.bytes.end = self.bytes.start;
    }

    /// The bytes, for others to share.
    #[inline]
    pub fn freeze(self) -> Bytes {
        match self.bytes.is_empty() {
            true => Bytes::default(),
            false => self.bytes,
        }
    }
}

impl Deref for Buffer {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        self.bytes.as_slice()
    }
}

impl DerefMut for Buffer {
    fn deref_mut(&mut self) -> &mut [u8] {
        let Some(buffer) = self.bytes.buffer else {
            return &mut [];
        };
        // SAFETY: the bytes before `end` are initialized, and nobody else has
        // a share of them.
        unsafe {
            let data = buffer.as_ref().data.add(self.bytes.start as usize);
            slice::from_raw_parts_mut(data.as_ptr(), self.bytes.len())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::num::NonZeroU32;
    use std::{
        sync::{Arc, Mutex},
        thread,
    };

    /// Sizes around the one from which the bytes are apart from the header.
    const SIZES: [usize; 6] = [
        1,
        100,
        LARGEST_WHOLE - Header::SIZE,
        LARGEST_WHOLE - Header::SIZE + 1,
        4096,
        100_000,
    ];

    fn data(size: usize) -> Vec<u8> {
        (0..size).map(|at| (at * 7 + at / 251) as u8).collect()
    }

    /// Fills a buffer at its end, as a copy from user memory does.
    fn written(data: &[u8]) -> Bytes {
        let mut buffer = Buffer::new(data.len());
        for part in data.chunks(1000) {
            // SAFETY: the buffer has room for all of `data`.
            unsafe {
                buffer.end().copy_from(part.as_ptr(), part.len());
                buffer.wrote(part.len());
            }
        }
        assert_eq!(buffer.room(), 0);
        buffer.freeze()
    }

    #[test]
    fn slices_keep_the_whole() {
        let whole = Bytes::copy_from(&data(5000));
        let slice = whole.slice(10..11);
        assert_eq!(slice.capacity(), 5000);
        assert!(slice.shares_with(&whole));
        assert!(!slice.shares_with(&Bytes::copy_from(&whole)));
        assert_eq!(Bytes::default().capacity(), 0);
        assert!(!Bytes::default().shares_with(&Bytes::default()));
    }

    #[test]
    fn slices_outlive_the_whole() {
        for data in SIZES.map(data) {
            for whole in [
                written(&data),
                Bytes::copy_from(&data),
                Bytes::from_vec(data.clone()),
            ] {
                assert_eq!(whole.as_slice(), data);
                let half = data.len() / 2;
                let (front, mut back) = (whole.slice(0..half), whole.slice(half..data.len()));
                drop(whole);
                assert_eq!(front.as_slice(), &data[..half]);
                drop(front);
                assert_eq!(back.as_slice(), &data[half..]);
                back.advance(back.len());
                assert!(back.is_empty() && back.buffer.is_none());
            }
        }
    }

    #[test]
    fn nothing_takes_no_buffer() {
        assert!(Buffer::new(0).freeze().buffer.is_none());
        assert!(Buffer::new(10).freeze().buffer.is_none());
        assert!(Bytes::from_vec(Vec::with_capacity(10)).buffer.is_none());
        assert!(Bytes::copy_from(b"").buffer.is_none());
        assert!(written(b"abc").slice(2..2).buffer.is_none());
        assert_eq!(Bytes::default().append(b"ab"), 0);
    }

    #[test]
    fn append_only_to_an_unshared_buffer() {
        let mut vec = Vec::with_capacity(8);
        vec.extend_from_slice(b"ab");
        let mut buffer = Buffer::new(8);
        buffer.extend(b"ab");
        for mut bytes in [Bytes::from_vec(vec), buffer.freeze()] {
            assert_eq!(bytes.append(b"cd"), 2);
            assert_eq!(bytes.as_slice(), b"abcd");
            let shared = bytes.slice(0..2);
            assert_eq!(bytes.append(b"ef"), 0);
            assert!(bytes.unshared().is_none());
            drop(shared);
            assert_eq!(bytes.append(b"efghij"), 4);
            assert_eq!(bytes.as_slice(), b"abcdefgh");
            // What is cut off is room again.
            bytes.truncate(3);
            assert_eq!(bytes.append(b"xyzxyz"), 5);
            bytes.unshared().unwrap()[0] = b'A';
            assert_eq!(bytes.as_slice(), b"Abcxyzxy");
        }
    }

    #[test]
    fn a_buffer_changes_until_it_is_shared() {
        let mut buffer = Buffer::try_new(10).unwrap();
        assert!(buffer.is_empty());
        buffer.extend(b"abc");
        buffer[1] = b'B';
        assert_eq!((&buffer[..], buffer.room()), (&b"aBc"[..], 7));
        assert_eq!(buffer.freeze().as_slice(), b"aBc");
    }

    #[test]
    fn a_lent_block_goes_home_after_the_last_share() {
        struct Blocks(Mutex<Vec<u32>>);
        impl Home for Blocks {
            fn take_back(self: Arc<Self>, block: Block) {
                self.0.lock().unwrap().push(block.index());
            }
        }
        let mut memory = data(4096);
        let bytes = NonNull::new(memory.as_mut_ptr()).unwrap();
        // SAFETY: they are initialized, and stay as they are to the end.
        let block = unsafe { Block::new(bytes, 4096, 7) };
        let home = Arc::new(Blocks(Mutex::default()));
        let share = block.lent(home.clone(), NonZeroU32::new(3).unwrap());
        // SAFETY: there are two more, and nobody writes to the block.
        let some = unsafe { share.another().bytes(10..20) };
        assert_eq!(some.as_slice(), &data(4096)[10..20]);
        let of_block = Arc::as_ptr(&home).cast();
        assert_eq!(some.place_in(of_block), Some((7, 10)));
        // SAFETY: there is one more.
        drop((some, unsafe { share.another() }));
        assert!(home.0.lock().unwrap().is_empty());
        drop(share);
        assert_eq!(*home.0.lock().unwrap(), [7]);
    }

    #[test]
    fn threads_share() {
        for data in SIZES.map(data) {
            for _ in 0..200 {
                let whole = written(&data);
                thread::scope(|scope| {
                    for part in 0..4 {
                        let range = data.len() * part / 4..data.len() * (part + 1) / 4;
                        let share = whole.slice(range.clone());
                        let data = &data;
                        scope.spawn(move || assert_eq!(share.as_slice(), &data[range]));
                    }
                    drop(whole);
                });
            }
        }
    }
}
