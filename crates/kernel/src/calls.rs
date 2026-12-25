//! The calls a kernel stack holds, as the kernel prints them when it stops
//! for good or is asked what its tasks are doing. They are addresses in the
//! kernel's code, which `cargo xtask test` names from the kernel's symbols.

use alloc::vec::Vec;
use core::{
    fmt::{self, Write},
    ptr,
    sync::atomic::{AtomicBool, Ordering},
};

use backtrace::Text;

use crate::{
    arch::{Context, CurrentArch},
    console, fatal,
    mm::{
        paging::{self, kernel_root},
        stack::INTERRUPT_STACK_PAGES,
        VirtAddr, PAGE_SIZE,
    },
};

/// The most calls shown for one stack.
const MAX_CALLS: usize = 48;

/// Writes ` in` and the return addresses among `words`, a stack from its
/// pointer up, or nothing when there are none.
pub(crate) fn write(out: &mut dyn Write, words: impl Iterator<Item = u64>) -> fmt::Result {
    let text = text();
    let mut calls = text.calls(words).take(MAX_CALLS).peekable();
    if calls.peek().is_some() {
        write!(out, " in")?;
    }
    calls.try_for_each(|call| write!(out, " {call:#x}"))
}

/// The return addresses on the stack from `stack_pointer` up, as many as there is
/// room for.
#[cfg(any(feature = "ktest", feature = "check-heap"))]
pub(crate) fn from(stack_pointer: usize, room: &mut [u64]) -> usize {
    let text = text();
    let calls = text.calls(words(stack_pointer).take(1024));
    room.iter_mut()
        .zip(calls)
        .map(|(to, call)| *to = call)
        .count()
}

/// The return addresses among `words`.
pub(crate) fn among(words: impl Iterator<Item = u64>) -> Vec<u64> {
    text().calls(words).take(MAX_CALLS).collect()
}

/// Where a CPU was when the kernel stopped.
pub(crate) struct Stop {
    /// The instruction that failed; none for a panic.
    pub at: Option<usize>,
    /// The link register, which alone holds the return address of a
    /// function that calls nothing, on a machine with one.
    pub link: Option<usize>,
    pub stack_pointer: usize,
}

impl Stop {
    /// In the function that calls this.
    #[inline(always)]
    pub(crate) fn here() -> Self {
        let marker = 0u64;
        Self {
            at: None,
            link: None,
            stack_pointer: (&raw const marker).addr(),
        }
    }

    /// Prints it as one line, for a caller that holds the console. Only the
    /// first stop is printed: a later one may come from reading a broken
    /// stack here.
    pub(crate) fn print(&self) {
        static PRINTED: AtomicBool = AtomicBool::new(false);
        if fatal::has_notes() && !PRINTED.swap(true, Ordering::Relaxed) {
            console::print_unlocked(format_args!("{self}\n"));
        }
    }
}

impl fmt::Display for Stop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Epitaph stopped")?;
        if let Some(at) = self.at {
            write!(f, " at {at:#x}")?;
        }
        let link = self.link.map(|link| link as u64);
        write(f, link.into_iter().chain(words(self.stack_pointer)))
    }
}

/// The words from `stack_pointer` up, as far as the largest stack reaches
/// and its pages are mapped. A stack that overflowed may have its pointer
/// in the unmapped page below it, and starts at the next one.
fn words(stack_pointer: usize) -> impl Iterator<Item = u64> {
    let start = match is_mapped(stack_pointer) {
        true => stack_pointer.next_multiple_of(8),
        false => (stack_pointer + 1).next_multiple_of(PAGE_SIZE),
    };
    let end = start.saturating_add(INTERRUPT_STACK_PAGES * PAGE_SIZE);
    let mut mapped = None;
    (start..end)
        .step_by(8)
        .take_while(move |&at| {
            let page = at / PAGE_SIZE;
            if mapped != Some(page) && is_mapped(at) {
                mapped = Some(page);
            }
            mapped == Some(page)
        })
        // SAFETY: the page is mapped, and any word may be read.
        .map(|at| unsafe { ptr::read_volatile(at as *const u64) })
}

fn is_mapped(address: usize) -> bool {
    let root = kernel_root();
    root.as_u64() != 0 && paging::is_mapped(root, VirtAddr::new(address as u64))
}

/// The kernel's code.
pub(crate) fn text() -> Text<'static> {
    extern "C" {
        static __text_start: u8;
        static __text_end: u8;
    }
    let start = &raw const __text_start;
    let len = (&raw const __text_end).addr() - start.addr();
    Text {
        machine: CurrentArch::MACHINE,
        base: start.addr() as u64,
        // SAFETY: the linker script puts both around the kernel's code,
        // which stays mapped and never changes.
        bytes: unsafe { core::slice::from_raw_parts(start, len) },
    }
}
