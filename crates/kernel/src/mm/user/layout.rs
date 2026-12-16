//! Where the parts of a program go in its address space, as on Linux: the
//! stack at the top, mappings from some way below it downwards, the program
//! at two thirds of the way up and its heap after it. Each of the four starts
//! at a random distance from there, so that nobody can guess an address.

use core::{
    ops::RangeInclusive,
    sync::atomic::{AtomicU32, Ordering},
};

use abi::native::translation::START;

use super::page_ceil;
use crate::{
    mm::{PAGE_SIZE, USER_END},
    random,
};

/// What `/proc/sys/kernel/randomize_va_space` says: 0 for no random places, 1
/// for all but the heap's, 2 for all.
pub static RANDOMIZE: AtomicU32 = AtomicU32::new(2);
/// How many bits of a mapping's page number are random,
/// `/proc/sys/vm/mmap_rnd_bits`.
pub static RANDOM_BITS: AtomicU32 = AtomicU32::new(28);
#[cfg(target_arch = "x86_64")]
pub const RANDOM_BITS_RANGE: RangeInclusive<u32> = 28..=32;
#[cfg(target_arch = "aarch64")]
pub const RANDOM_BITS_RANGE: RangeInclusive<u32> = 18..=33;

/// `RLIMIT_STACK` where nobody set it, `_STK_LIM`.
pub const STACK_LIMIT: u64 = 8 << 20;
/// What stays free between a stack and the mapping below it.
pub const STACK_GUARD: u64 = 256 * PAGE;

const PAGE: u64 = PAGE_SIZE as u64;
/// The top of a stack that is at no random place.
const STACK_TOP: u64 = 0x7fff_ffff_f000;
/// Where a position-independent program starts that is at none.
pub const PROGRAM: u64 = (USER_END / 3 * 2) & !(PAGE - 1);

/// How far below `STACK_TOP` a stack starts at most.
const STACK_SPREAD: u64 = 16 << 30;
/// How far after its program a heap starts at most.
const HEAP_SPREAD: u64 = 1 << 30;
/// How far below the strings at its top the rest of a stack starts at most.
const STRINGS_SPREAD: u64 = 8192;
/// How much of the address space is a translator's, if there is one.
const FOR_TRANSLATOR: u64 = (STACK_TOP + PAGE) - START;
/// The least and the most that the mappings leave to the stack.
const LEAST_FOR_STACK: u64 = 128 << 20;
const MOST_FOR_STACK: u64 = USER_END / 6 * 5;

#[derive(Clone, Copy, Debug)]
pub struct Layout {
    pub stack_top: u64,
    /// What a stack leaves free between its strings and the rest.
    pub below_strings: u64,
    /// Mappings placed anywhere go top-down from here.
    pub mmap_top: u64,
    /// Where a position-independent program starts.
    pub program: u64,
    /// What lies between the program and its heap.
    pub before_heap: u64,
    /// Where the stack and the mappings of a translator go, all of which is
    /// above [`START`].
    pub translator: Part,
    pub has_translator: bool,
}

/// The places of a translator's own.
#[derive(Clone, Copy, Debug)]
pub struct Part {
    pub stack_top: u64,
    pub mmap_top: u64,
}

impl Layout {
    /// The same for a program that a translator goes above.
    pub fn below_translator(self) -> Layout {
        Layout {
            stack_top: self.stack_top - FOR_TRANSLATOR,
            mmap_top: self.mmap_top - FOR_TRANSLATOR,
            has_translator: true,
            ..self
        }
    }

    /// Whether `address` is in the part of the program's translator.
    pub fn is_of_translator(&self, address: u64) -> bool {
        self.has_translator && address >= START
    }

    /// The same for every program that may have a stack of `stack_limit`
    /// bytes.
    pub fn fixed(stack_limit: u64) -> Layout {
        Layout::with(stack_limit, 0, |_| 0)
    }

    /// For a new program that may have a stack of `stack_limit` bytes, as
    /// random as `/proc/sys` says.
    pub fn new(stack_limit: u64) -> Layout {
        let level = RANDOMIZE.load(Ordering::Relaxed);
        if level == 0 {
            return Layout::fixed(stack_limit);
        }
        let mut layout = Layout::with(stack_limit, STACK_SPREAD, |spread| {
            let mut bytes = [0; 8];
            random::fill(&mut bytes);
            u64::from_le_bytes(bytes) % spread
        });
        if level == 1 {
            layout.before_heap = 0;
        }
        layout
    }

    /// With each place as far as `random` says, which gets how far it may
    /// be at most.
    fn with(stack_limit: u64, stack_spread: u64, mut random: impl FnMut(u64) -> u64) -> Layout {
        let mappings = PAGE << RANDOM_BITS.load(Ordering::Relaxed);
        let mut pages = |spread| random(spread) & !(PAGE - 1);
        let for_stack = page_ceil(stack_limit)
            .unwrap_or(u64::MAX)
            .saturating_add(stack_spread + STACK_GUARD)
            .clamp(LEAST_FOR_STACK, MOST_FOR_STACK);
        let under_stack = STACK_TOP - for_stack;
        Layout {
            stack_top: STACK_TOP - pages(STACK_SPREAD),
            // At least half of what is there is for the mappings.
            mmap_top: (under_stack & !(PAGE - 1)) - pages(mappings.min(under_stack / 2)),
            program: PROGRAM + pages(mappings),
            before_heap: pages(HEAP_SPREAD),
            translator: Part {
                stack_top: STACK_TOP - pages(STACK_SPREAD),
                mmap_top: STACK_TOP - 2 * STACK_SPREAD - pages(FOR_TRANSLATOR / 4),
            },
            has_translator: false,
            below_strings: random(STRINGS_SPREAD) & !15,
        }
    }
}
