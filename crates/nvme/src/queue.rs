//! A submission queue and the completion queue of the same number, in
//! memory the controller reaches.
//!
//! The driver writes commands at the submission queue's tail and tells the
//! controller the new tail through a doorbell; the controller writes
//! completions, whose phase bit flips each time around, so the driver sees
//! a new one without reading an index. A command takes a slot from
//! [`Pair::submit`] until its completion comes back through
//! [`Pair::complete`]. Its ID holds the slot and how often the slot was
//! used, so a completion that comes twice, or late, names no command.

use alloc::{boxed::Box, vec, vec::Vec};
use core::ptr::NonNull;
use core::sync::atomic::{fence, AtomicU32, Ordering};

use crate::Command;

const PHASE: u32 = 1 << 16;

/// A completion queue entry, in the four words the controller writes.
#[repr(C, align(16))]
struct Entry([AtomicU32; 4]);

/// How a command ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Completion {
    pub slot: u16,
    /// The command's own result, for those that have one.
    pub result: u32,
    /// The status code type and code; 0 is success.
    pub status: u16,
    /// Whether the controller says that the same command would fail again.
    pub permanent: bool,
}

pub struct Pair {
    size: u16,
    commands: NonNull<Command>,
    completions: NonNull<Entry>,
    tail: u16,
    head: u16,
    phase: bool,
    /// How often each slot was used, and whether it is in use.
    slots: Box<[(u8, bool)]>,
    free: Vec<u16>,
}

// SAFETY: the pair owns its memory; the controller is the only other party,
// and it is reached through volatile and atomic accesses.
unsafe impl Send for Pair {}

impl Pair {
    /// The most entries a pair has: a slot takes one byte of an ID.
    pub const MAX_ENTRIES: u16 = 256;

    /// The bytes of the submission queue and of the completion queue.
    pub const fn bytes(size: u16) -> [usize; 2] {
        [64 * size as usize, 16 * size as usize]
    }

    /// Takes over a pair of queues of `size` entries and empties it.
    ///
    /// # Safety
    ///
    /// `commands` and `completions` start on a page, are as long as
    /// [`Pair::bytes`] says, and are used by nothing but this pair and the
    /// controller for as long as the pair lives.
    ///
    /// # Panics
    ///
    /// If `size` is below 2 or above [`Pair::MAX_ENTRIES`].
    pub unsafe fn new(size: u16, commands: NonNull<u8>, completions: NonNull<u8>) -> Pair {
        assert!((2..=Self::MAX_ENTRIES).contains(&size));
        let mut pair = Pair {
            size,
            commands: commands.cast(),
            completions: completions.cast(),
            tail: 0,
            head: 0,
            phase: true,
            // A full submission queue keeps one entry empty.
            slots: vec![(0, false); usize::from(size) - 1].into_boxed_slice(),
            free: Vec::with_capacity(usize::from(size)),
        };
        pair.reset();
        pair
    }

    /// Empties both queues and frees every slot, for a controller that was
    /// reset and reaches neither.
    pub fn reset(&mut self) {
        let [commands, completions] = Self::bytes(self.size);
        // SAFETY: the areas have these sizes, and the controller, which was
        // reset or never had them, does not reach them.
        unsafe {
            core::ptr::write_bytes(self.commands.as_ptr().cast::<u8>(), 0, commands);
            core::ptr::write_bytes(self.completions.as_ptr().cast::<u8>(), 0, completions);
        }
        (self.tail, self.head, self.phase) = (0, 0, true);
        self.free.clear();
        self.free.extend((0..self.slots.len() as u16).rev());
        for slot in &mut self.slots {
            slot.1 = false;
        }
    }

    pub fn size(&self) -> u16 {
        self.size
    }

    /// The slot the next [`Pair::submit`] takes; `None` while every one is
    /// in use.
    pub fn next_slot(&self) -> Option<u16> {
        self.free.last().copied()
    }

    /// Puts `command` in the submission queue and returns its slot. The
    /// controller sees it once the doorbell has [`Pair::tail`].
    pub fn submit(&mut self, mut command: Command) -> Option<u16> {
        let slot = self.free.pop()?;
        let (uses, busy) = &mut self.slots[usize::from(slot)];
        *uses = uses.wrapping_add(1);
        *busy = true;
        command.0[0] |= (u32::from(*uses) << 8 | u32::from(slot)) << 16;
        // SAFETY: the tail is below `size`, and the controller has read
        // every command whose slot is free, so it is done with the entry.
        unsafe {
            self.commands
                .as_ptr()
                .add(usize::from(self.tail))
                .write_volatile(command)
        };
        self.tail = (self.tail + 1) % self.size;
        Some(slot)
    }

    /// What to write to the submission queue's doorbell.
    pub fn tail(&self) -> u16 {
        self.tail
    }

    /// What to write to the completion queue's doorbell.
    pub fn head(&self) -> u16 {
        self.head
    }

    /// The next completion of a command in flight, whose slot is free
    /// again. Looks at no more entries than the queue has, so a controller
    /// that keeps writing cannot hold the caller; each entry interrupts,
    /// so what it leaves is looked at then.
    pub fn complete(&mut self) -> Option<Completion> {
        for _ in 0..self.size {
            // SAFETY: the head is below `size`.
            let entry = unsafe { &*self.completions.as_ptr().add(usize::from(self.head)) };
            let last = entry.0[3].load(Ordering::Relaxed);
            if (last & PHASE != 0) != self.phase {
                return None;
            }
            // The other words are read after the phase that says they are
            // there.
            fence(Ordering::Acquire);
            let result = entry.0[0].load(Ordering::Relaxed);
            self.head += 1;
            if self.head == self.size {
                self.head = 0;
                self.phase = !self.phase;
            }
            let (slot, uses) = (last & 0xff, (last >> 8) as u8);
            let Some(state) = self.slots.get_mut(slot as usize) else {
                continue;
            };
            if *state != (uses, true) {
                continue;
            }
            state.1 = false;
            self.free.push(slot as u16);
            return Some(Completion {
                slot: slot as u16,
                result,
                status: (last >> 17) as u16 & 0x7ff,
                permanent: last >> 31 != 0,
            });
        }
        None
    }
}
