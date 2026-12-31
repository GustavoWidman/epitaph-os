//! NVMe as a controller speaks it, without its registers or interrupts:
//! the capability register, the commands a driver sends, what the identify
//! commands return, the lists that describe a command's memory, and one
//! submission and completion queue pair in memory ([`Pair`]).
//!
//! Everything a controller returns is untrusted: a field out of range is
//! refused, and a completion that names no command in flight is dropped.

#![no_std]

extern crate alloc;

mod health;
pub mod host;
mod identify;
mod name;
mod query;
mod queue;

pub use health::{celsius, Temperatures};
pub use host::HostMemory;
pub use identify::{active_namespaces, controller, namespace, Controller, Namespace};
pub use name::{Identity, Names};
pub use query::Query;
pub use queue::{Completion, Pair};

/// The page the driver has the controller use, in every list and queue.
pub const PAGE: u64 = 4096;

/// The capability register, `CAP`.
#[derive(Clone, Copy, Debug)]
pub struct Capabilities(pub u64);

impl Capabilities {
    /// The most entries a queue may have.
    pub fn max_entries(self) -> u32 {
        (self.0 as u32 & 0xffff) + 1
    }

    /// The bytes between two doorbells.
    pub fn doorbell_stride(self) -> usize {
        4 << ((self.0 >> 32) & 0xf)
    }

    /// The longest the controller takes to become ready or stop being it,
    /// in milliseconds.
    pub fn ready_timeout_ms(self) -> u64 {
        ((self.0 >> 24) & 0xff) * 500
    }

    /// Whether it has the NVM command set and takes 4 KiB pages.
    pub fn usable(self) -> bool {
        let nvm = self.0 >> 37 & 1 != 0;
        let smallest_page = (self.0 >> 48) & 0xf;
        nvm && smallest_page == 0
    }
}

const ADMIN_CREATE_SQ: u8 = 0x01;
const ADMIN_CREATE_CQ: u8 = 0x05;
const ADMIN_IDENTIFY: u8 = 0x06;
const ADMIN_SET_FEATURES: u8 = 0x09;
const FEATURE_QUEUES: u32 = 0x07;
const FEATURE_HOST_MEMORY: u32 = 0x0d;

const IO_FLUSH: u8 = 0x00;
const IO_WRITE: u8 = 0x01;
const IO_READ: u8 = 0x02;
const IO_DATASET: u8 = 0x09;

const FUA: u32 = 1 << 30;
const DEALLOCATE: u32 = 1 << 2;
const HOST_MEMORY_ON: u32 = 1;
const HOST_MEMORY_RETURNED: u32 = 1 << 1;

/// What an identify command asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Identify {
    /// One namespace, by its number.
    Namespace(u32),
    Controller,
    /// The active namespaces numbered above this one.
    NamespacesAfter(u32),
    /// The names of a namespace that no other has.
    NamesOf(u32),
}

/// A submission queue entry. Its command ID is the queue's to set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C, align(64))]
pub struct Command(pub [u32; 16]);

impl Command {
    fn new(opcode: u8, namespace: u32) -> Command {
        let mut words = [0; 16];
        words[0] = u32::from(opcode);
        words[1] = namespace;
        Command(words)
    }

    /// Points the command at its memory, as [`describe`] gives it.
    pub fn with_memory(mut self, memory: [u64; 2]) -> Command {
        for (index, address) in memory.into_iter().enumerate() {
            self.0[6 + 2 * index] = address as u32;
            self.0[7 + 2 * index] = (address >> 32) as u32;
        }
        self
    }

    /// Asks for an identify page, into the page at `page`.
    pub fn identify(what: Identify, page: u64) -> Command {
        let (namespace, structure) = match what {
            Identify::Namespace(id) => (id, 0),
            Identify::Controller => (0, 1),
            Identify::NamespacesAfter(id) => (id, 2),
            Identify::NamesOf(id) => (id, 3),
        };
        let mut command = Command::new(ADMIN_IDENTIFY, namespace).with_memory([page, 0]);
        command.0[10] = structure;
        command
    }

    /// Asks for `count` pairs of I/O queues; see [`granted_queues`].
    pub fn set_queue_count(count: u16) -> Command {
        let count = u32::from(count.max(1) - 1);
        let mut command = Command::new(ADMIN_SET_FEATURES, 0);
        command.0[10] = FEATURE_QUEUES;
        command.0[11] = count << 16 | count;
        command
    }

    /// Lends the controller `blocks`, whose [`host::Block::entry`]s are at
    /// `list`. `is_returned` if it had the same before its reset and nobody
    /// changed them.
    pub fn lend_memory(blocks: &[host::Block], list: u64, is_returned: bool) -> Command {
        let mut command = Command::take_memory_back();
        command.0[11] = match is_returned {
            true => HOST_MEMORY_ON | HOST_MEMORY_RETURNED,
            false => HOST_MEMORY_ON,
        };
        command.0[12] = host::pages(blocks) as u32;
        command.0[13] = list as u32;
        command.0[14] = (list >> 32) as u32;
        command.0[15] = blocks.len() as u32;
        command
    }

    /// Has the controller do without the memory it was lent, which is the
    /// kernel's again once this ends.
    pub fn take_memory_back() -> Command {
        let mut command = Command::new(ADMIN_SET_FEATURES, 0);
        command.0[10] = FEATURE_HOST_MEMORY;
        command
    }

    /// Creates completion queue `id` of `entries` entries in the physically
    /// contiguous memory at `base`, which interrupts through `vector`.
    pub fn create_completion_queue(id: u16, entries: u16, base: u64, vector: u16) -> Command {
        let mut command = Command::new(ADMIN_CREATE_CQ, 0).with_memory([base, 0]);
        command.0[10] = u32::from(entries - 1) << 16 | u32::from(id);
        command.0[11] = u32::from(vector) << 16 | 0b11;
        command
    }

    /// Creates submission queue `id`, whose commands complete on the
    /// completion queue of the same number.
    pub fn create_submission_queue(id: u16, entries: u16, base: u64) -> Command {
        let mut command = Command::new(ADMIN_CREATE_SQ, 0).with_memory([base, 0]);
        command.0[10] = u32::from(entries - 1) << 16 | u32::from(id);
        command.0[11] = u32::from(id) << 16 | 1;
        command
    }

    fn transfer(opcode: u8, namespace: u32, block: u64, blocks: u16) -> Command {
        let mut command = Command::new(opcode, namespace);
        command.0[10] = block as u32;
        command.0[11] = (block >> 32) as u32;
        // The field counts from 0, as one block.
        command.0[12] = u32::from(blocks.max(1) - 1);
        command
    }

    pub fn read(namespace: u32, block: u64, blocks: u16) -> Command {
        Command::transfer(IO_READ, namespace, block, blocks)
    }

    /// Writes `blocks` blocks at `block`, durably when the command ends if
    /// `fua`.
    pub fn write(namespace: u32, block: u64, blocks: u16, fua: bool) -> Command {
        let mut command = Command::transfer(IO_WRITE, namespace, block, blocks);
        if fua {
            command.0[12] |= FUA;
        }
        command
    }

    pub fn flush(namespace: u32) -> Command {
        Command::new(IO_FLUSH, namespace)
    }

    /// Deallocates the one range the [`dataset_range`] in its memory holds.
    pub fn deallocate(namespace: u32) -> Command {
        let mut command = Command::new(IO_DATASET, namespace);
        command.0[11] = DEALLOCATE;
        command
    }
}

/// The I/O queue pairs a controller grants, from the first word of the
/// completion of [`Command::set_queue_count`].
pub fn granted_queues(result: u32) -> u32 {
    (result & 0xffff).min(result >> 16) + 1
}

/// The memory of [`Command::deallocate`] of `blocks` blocks from `block`.
pub fn dataset_range(block: u64, blocks: u32) -> [u64; 2] {
    [u64::from(blocks) << 32, block]
}

/// Describes the memory of a command, `(address, length)` pieces in order:
/// returns its two data pointers, filling `list`, which lies at bus address
/// `list_at` inside one page, when it takes more than two pages.
///
/// `None` when the pieces cannot be described: a piece that does not start
/// on a page, but for the first, or does not end on one, but for the last,
/// or more pages than `list` holds beside the first.
pub fn describe(
    pieces: impl Iterator<Item = (u64, u32)>,
    list: &mut [u64],
    list_at: u64,
) -> Option<[u64; 2]> {
    let mut first = None;
    let mut listed = 0;
    let mut ended_on_page = true;
    for (address, len) in pieces.filter(|&(_, len)| len != 0) {
        if !ended_on_page || (first.is_some() && address % PAGE != 0) {
            return None;
        }
        let end = address.checked_add(u64::from(len))?;
        ended_on_page = end % PAGE == 0;
        let mut at = address;
        while at < end {
            if first.is_none() {
                first = Some(at);
            } else {
                *list.get_mut(listed)? = at;
                listed += 1;
            }
            at = (at / PAGE + 1) * PAGE;
        }
    }
    let second = match listed {
        0 => 0,
        1 => list[0],
        _ => list_at,
    };
    Some([first?, second])
}
