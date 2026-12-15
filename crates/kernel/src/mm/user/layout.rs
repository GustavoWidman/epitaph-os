//! Where the parts of a program go in its address space, as on Linux: the
//! stack at the top, mappings from some way below it downwards, the program
//! at two thirds of the way up and its heap after it.

use super::page_ceil;
use crate::mm::{PAGE_SIZE, USER_END};

/// `RLIMIT_STACK` where nobody set it, `_STK_LIM`.
pub const STACK_LIMIT: u64 = 8 << 20;
/// What stays free between a stack and the mapping below it.
pub const STACK_GUARD: u64 = 256 * PAGE;

const PAGE: u64 = PAGE_SIZE as u64;
/// The top of a stack.
const STACK_TOP: u64 = USER_END - PAGE;
/// Where a position-independent program starts.
pub const PROGRAM: u64 = (USER_END / 3 * 2) & !(PAGE - 1);

/// The least and the most that the mappings leave to the stack.
const LEAST_FOR_STACK: u64 = 128 << 20;
const MOST_FOR_STACK: u64 = USER_END / 6 * 5;

#[derive(Clone, Copy, Debug)]
pub struct Layout {
    pub stack_top: u64,
    /// Mappings placed anywhere go top-down from here.
    pub mmap_top: u64,
}

impl Layout {
    /// For a program that may have a stack of `stack_limit` bytes.
    pub fn fixed(stack_limit: u64) -> Layout {
        let for_stack = page_ceil(stack_limit)
            .unwrap_or(u64::MAX)
            .saturating_add(STACK_GUARD)
            .clamp(LEAST_FOR_STACK, MOST_FOR_STACK);
        Layout {
            stack_top: STACK_TOP,
            mmap_top: (STACK_TOP - for_stack) & !(PAGE - 1),
        }
    }
}
