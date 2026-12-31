//! The driver side of a virtio 1.x split virtqueue.
//!
//! A split queue is three areas the driver allocates and the device reaches
//! by DMA: the descriptor table, which the driver writes and the device reads;
//! the available ring, where the driver publishes the heads of descriptor
//! chains; and the used ring, where the device returns them with the number
//! of bytes it wrote. [`SplitQueue`] keeps the driver's state: the free
//! descriptors, its copy of the available index, and how far it has read the
//! used ring. It never trusts what the device writes: a used element that
//! names a descriptor the driver did not hand out is ignored.
//!
//! With `VIRTIO_F_EVENT_IDX` each side tells the other at which index it next
//! wants to hear from it, so a driver that adds many requests notifies once
//! and a device that completes many interrupts once.
//!
//! The areas are shared with a device that runs concurrently, so every access
//! to them is atomic or volatile, ordered by the barriers the virtio
//! specification asks for. The caller rings the doorbell and owns the buffers.

#![no_std]

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec;
use core::fmt;
use core::ptr::NonNull;
use core::sync::atomic::{fence, AtomicU16, AtomicU32, Ordering};

/// The descriptor continues in `next`.
pub const DESC_F_NEXT: u16 = 1;
/// The device writes the buffer, rather than reads it.
pub const DESC_F_WRITE: u16 = 2;
/// The buffer is a table of descriptors.
pub const DESC_F_INDIRECT: u16 = 4;

/// In the available ring's flags: do not interrupt, without event index.
const AVAIL_F_NO_INTERRUPT: u16 = 1;
/// In the used ring's flags: do not notify, without event index.
const USED_F_NO_NOTIFY: u16 = 1;

/// The largest queue the specification allows.
pub const MAX_SIZE: u16 = 32768;

/// One entry of a descriptor table, in the device's byte order (virtio 1.x
/// is little-endian, as both architectures the kernel runs on are).
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Descriptor {
    pub addr: u64,
    pub len: u32,
    pub flags: u16,
    pub next: u16,
}

/// One buffer of a request: a bus address and a length, written by the
/// device or read by it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment {
    pub addr: u64,
    pub len: u32,
    pub device_writes: bool,
}

impl Segment {
    fn descriptor(&self, next: Option<u16>) -> Descriptor {
        let mut flags = if self.device_writes { DESC_F_WRITE } else { 0 };
        if next.is_some() {
            flags |= DESC_F_NEXT;
        }
        Descriptor {
            addr: self.addr,
            len: self.len,
            flags,
            next: next.unwrap_or(0),
        }
    }
}

/// Fills `table` with an indirect descriptor table for `segments`, chained
/// in order, and returns the bytes it covers.
///
/// # Panics
///
/// If `table` is shorter than `segments`.
pub fn fill_indirect(table: &mut [Descriptor], segments: &[Segment]) -> u32 {
    for (index, segment) in segments.iter().enumerate() {
        let next = (index + 1 < segments.len()).then_some(index as u16 + 1);
        table[index] = segment.descriptor(next);
    }
    (segments.len() * size_of::<Descriptor>()) as u32
}

/// The byte sizes of the three areas of a queue of `size` entries, with the
/// event index fields included. Each area must start aligned to its
/// [`Layout::ALIGN`] entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub descriptors: usize,
    pub available: usize,
    pub used: usize,
}

impl Layout {
    /// The alignments of the descriptor table, the available ring and the
    /// used ring.
    pub const ALIGN: [usize; 3] = [16, 2, 4];

    pub const fn new(size: u16) -> Layout {
        let size = size as usize;
        Layout {
            descriptors: 16 * size,
            available: 6 + 2 * size,
            used: 6 + 8 * size,
        }
    }
}

#[repr(C)]
struct UsedElement {
    id: AtomicU32,
    len: AtomicU32,
}

/// How far the driver and the device are with a queue. Shown, it tells who has
/// the next step: `used` ahead of `taken` is the driver's, and `available`
/// ahead of `used` the device's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Indices {
    /// How many chains the device was given.
    pub available: u16,
    /// The one of which it asked to be told, with the event index. It has seen
    /// those before.
    pub event: Option<u16>,
    /// How many it says it has finished.
    pub used: u16,
    /// How many of these the driver took.
    pub taken: u16,
}

impl fmt::Display for Indices {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "available {}", self.available)?;
        if let Some(event) = self.event {
            write!(f, ", event {event}")?;
        }
        write!(f, ", used {}, taken {}", self.used, self.taken)
    }
}

/// The driver's half of one split virtqueue.
pub struct SplitQueue {
    size: u16,
    descriptors: NonNull<Descriptor>,
    /// `flags`, `idx`, `ring[size]`, `used_event`.
    available: NonNull<AtomicU16>,
    /// `flags`, `idx`, then `ring[size]` of elements, then `avail_event`.
    used: NonNull<u8>,
    event_index: bool,
    /// The free descriptors, chained through `next_free`.
    free_head: u16,
    free: u16,
    /// The driver's own copy of each descriptor's `next`, and of the chain
    /// length at each head that is in flight (zero when it is not), so
    /// freeing a chain never reads memory the device can reach.
    links: Box<[Link]>,
    /// The available index the driver has written, and its value at the
    /// last notification.
    avail_idx: u16,
    notified_idx: u16,
    /// How far the driver has read the used ring.
    last_used: u16,
}

#[derive(Clone, Copy, Default)]
struct Link {
    next: u16,
    chain: u16,
}

// SAFETY: the queue owns its areas; the device is the only other party, and
// it is reached through atomics and fences.
unsafe impl Send for SplitQueue {}

impl SplitQueue {
    /// Takes over a queue of `size` entries whose areas start at the given
    /// addresses, zeroes them and frees every descriptor.
    ///
    /// # Safety
    ///
    /// Each area is as large as [`Layout::new`] says, aligned as
    /// [`Layout::ALIGN`] says, and used by nothing but this queue and the
    /// device for as long as the queue lives.
    pub unsafe fn new(
        size: u16,
        descriptors: NonNull<Descriptor>,
        available: NonNull<u8>,
        used: NonNull<u8>,
        event_index: bool,
    ) -> SplitQueue {
        assert!(size > 0 && size <= MAX_SIZE);
        let layout = Layout::new(size);
        // SAFETY: the caller hands over the areas with these sizes.
        unsafe {
            core::ptr::write_bytes(descriptors.as_ptr().cast::<u8>(), 0, layout.descriptors);
            core::ptr::write_bytes(available.as_ptr(), 0, layout.available);
            core::ptr::write_bytes(used.as_ptr(), 0, layout.used);
        }
        let mut links = vec![Link::default(); usize::from(size)].into_boxed_slice();
        for (index, link) in links.iter_mut().enumerate() {
            link.next = (index as u16).wrapping_add(1);
        }
        SplitQueue {
            size,
            descriptors,
            available: available.cast(),
            used,
            event_index,
            free_head: 0,
            free: size,
            links,
            avail_idx: 0,
            notified_idx: 0,
            last_used: 0,
        }
    }

    pub fn size(&self) -> u16 {
        self.size
    }

    /// How many descriptors are free.
    pub fn free(&self) -> u16 {
        self.free
    }

    /// Writes `segments` as one chain of direct descriptors and queues its
    /// head for the device, which sees it after [`SplitQueue::publish`].
    /// Returns the head, which [`SplitQueue::pop_used`] gives back, or
    /// `None` when too few descriptors are free.
    pub fn add(&mut self, segments: &[Segment]) -> Option<u16> {
        if segments.is_empty() || segments.len() > usize::from(self.free) {
            return None;
        }
        let head = self.free_head;
        let mut index = head;
        for (position, segment) in segments.iter().enumerate() {
            let last = position + 1 == segments.len();
            let next = self.links[usize::from(index)].next;
            self.write_descriptor(index, segment.descriptor((!last).then_some(next)));
            if !last {
                index = next;
            }
        }
        self.free_head = self.links[usize::from(index)].next;
        self.free -= segments.len() as u16;
        self.links[usize::from(head)].chain = segments.len() as u16;
        self.push_available(head);
        Some(head)
    }

    /// Queues one descriptor that points at an indirect table of `len`
    /// bytes at bus address `table`, filled with [`fill_indirect`]. The
    /// table must stay put until the head comes back.
    pub fn add_indirect(&mut self, table: u64, len: u32) -> Option<u16> {
        if self.free == 0 {
            return None;
        }
        let head = self.free_head;
        self.write_descriptor(
            head,
            Descriptor {
                addr: table,
                len,
                flags: DESC_F_INDIRECT,
                next: 0,
            },
        );
        self.free_head = self.links[usize::from(head)].next;
        self.free -= 1;
        self.links[usize::from(head)].chain = 1;
        self.push_available(head);
        Some(head)
    }

    fn write_descriptor(&mut self, index: u16, descriptor: Descriptor) {
        // SAFETY: `index` is below `size`, so the entry lies in the table;
        // the device only reads entries the driver has published, and this
        // one is free.
        unsafe {
            self.descriptors
                .as_ptr()
                .add(usize::from(index))
                .write_volatile(descriptor)
        };
    }

    fn push_available(&mut self, head: u16) {
        let slot = 2 + usize::from(self.avail_idx % self.size);
        self.available_field(slot).store(head, Ordering::Relaxed);
        self.avail_idx = self.avail_idx.wrapping_add(1);
    }

    fn available_field(&self, index: usize) -> &AtomicU16 {
        // SAFETY: every caller's index is below `3 + size`, inside the area.
        unsafe { &*self.available.as_ptr().add(index) }
    }

    fn used_u16(&self, offset: usize) -> &AtomicU16 {
        // SAFETY: the offsets callers pass are `0`, `2` and `4 + 8 * size`,
        // inside the area and two-byte aligned.
        unsafe { &*self.used.as_ptr().add(offset).cast::<AtomicU16>() }
    }

    fn used_element(&self, index: u16) -> &UsedElement {
        let offset = 4 + 8 * usize::from(index % self.size);
        // SAFETY: the element lies inside the area, four-byte aligned.
        unsafe { &*self.used.as_ptr().add(offset).cast::<UsedElement>() }
    }

    /// How far the driver and the device are, as the shared memory has it.
    pub fn indices(&self) -> Indices {
        let event = self.used_u16(4 + 8 * usize::from(self.size));
        Indices {
            available: self.available_field(1).load(Ordering::Relaxed),
            event: self.event_index.then(|| event.load(Ordering::Relaxed)),
            used: self.used_u16(2).load(Ordering::Relaxed),
            taken: self.last_used,
        }
    }

    /// Makes what was added visible to the device, for it to find if it looks.
    /// [`SplitQueue::publish`] later says whether to tell it.
    pub fn expose(&mut self) {
        // The descriptors and ring entries must be visible before the index.
        self.available_field(1)
            .store(self.avail_idx, Ordering::Release);
    }

    /// How many chains were added since the last [`SplitQueue::publish`].
    pub fn unpublished(&self) -> u16 {
        self.avail_idx.wrapping_sub(self.notified_idx)
    }

    /// Makes the chains added since the last call visible to the device,
    /// and says whether the device asked to be notified of them.
    pub fn publish(&mut self) -> bool {
        self.expose();
        // And the index before the device's wish is read: the device checks
        // in the other order.
        fence(Ordering::SeqCst);
        let old = self.notified_idx;
        let new = self.avail_idx;
        self.notified_idx = new;
        if self.event_index {
            let event = self.used_u16(4 + 8 * usize::from(self.size));
            need_event(event.load(Ordering::Relaxed), new, old)
        } else {
            self.used_u16(0).load(Ordering::Relaxed) & USED_F_NO_NOTIFY == 0
        }
    }

    /// The next chain the device has finished with: its head and the bytes
    /// the device wrote. Its descriptors are free again.
    pub fn pop_used(&mut self) -> Option<(u16, u32)> {
        loop {
            if self.used_u16(2).load(Ordering::Acquire) == self.last_used {
                return None;
            }
            let element = self.used_element(self.last_used);
            let (id, len) = (
                element.id.load(Ordering::Relaxed),
                element.len.load(Ordering::Relaxed),
            );
            self.last_used = self.last_used.wrapping_add(1);
            let Ok(head) = u16::try_from(id) else {
                continue;
            };
            if head >= self.size || self.links[usize::from(head)].chain == 0 {
                continue;
            }
            self.release(head);
            return Some((head, len));
        }
    }

    fn release(&mut self, head: u16) {
        let chain = core::mem::take(&mut self.links[usize::from(head)].chain);
        let mut last = head;
        for _ in 1..chain {
            last = self.links[usize::from(last)].next;
        }
        self.links[usize::from(last)].next = self.free_head;
        self.free_head = head;
        self.free += chain;
    }

    /// Asks the device to interrupt when it next uses a chain. Returns
    /// whether chains are already waiting, which the device may not
    /// interrupt for: the caller then polls again.
    pub fn enable_interrupts(&mut self) -> bool {
        self.interrupt_after(0)
    }

    /// Asks the device to interrupt once it has used three quarters of the
    /// chains that it has, for who has enough to do then and nothing before.
    /// Returns whether it has used that many already, for which it may not
    /// interrupt. Without the event index it interrupts for each chain.
    pub fn enable_late_interrupts(&mut self) -> bool {
        let outstanding = self.avail_idx.wrapping_sub(self.last_used);
        self.interrupt_after((u32::from(outstanding) * 3 / 4) as u16)
    }

    /// Asks for an interrupt for the chain after the next `chains`. Returns
    /// whether that one is used already.
    fn interrupt_after(&mut self, chains: u16) -> bool {
        if self.event_index {
            let slot = 2 + usize::from(self.size);
            self.available_field(slot)
                .store(self.last_used.wrapping_add(chains), Ordering::Relaxed);
        } else {
            self.available_field(0).store(0, Ordering::Relaxed);
        }
        fence(Ordering::SeqCst);
        let used = self.used_u16(2).load(Ordering::Relaxed);
        used.wrapping_sub(self.last_used) > chains
    }

    /// Asks the device not to interrupt. Without the event index this is a
    /// flag; with it, interrupts stop once the event falls behind.
    pub fn disable_interrupts(&mut self) {
        if !self.event_index {
            self.available_field(0)
                .store(AVAIL_F_NO_INTERRUPT, Ordering::Relaxed);
        }
    }

    /// The descriptor table entry at `index`, as the device would read it.
    /// For tests and devices simulated in software.
    pub fn descriptor(&self, index: u16) -> Descriptor {
        assert!(index < self.size);
        // SAFETY: `index` is inside the table.
        unsafe {
            self.descriptors
                .as_ptr()
                .add(usize::from(index))
                .read_volatile()
        }
    }
}

/// Whether a side that has moved its index from `old` to `new` must tell the
/// other, which asked to hear once the index passes `event`.
pub fn need_event(event: u16, new: u16, old: u16) -> bool {
    new.wrapping_sub(event).wrapping_sub(1) < new.wrapping_sub(old)
}
