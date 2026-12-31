//! The calls a kernel stack holds, as the kernel prints them when it stops
//! for good or is asked what its tasks are doing. They are addresses in the
//! kernel's code, which `cargo xtask test` names from the kernel's symbols. A
//! kernel that stops for good names them itself too, as it may do so where
//! nobody has those.

use alloc::vec::Vec;
use core::{
    fmt::{self, Write},
    ptr,
    sync::atomic::{AtomicBool, Ordering},
};

use ::names::Names;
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
/// The most of them that are named, so that a screen has room for what comes
/// before them.
const MAX_NAMES: usize = 16;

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

    /// Prints it, for a caller that holds the console: a line with the
    /// addresses, and one with the name of each of the first ones. Only the
    /// first stop is printed: a later one may come from reading a broken
    /// stack here.
    pub(crate) fn print(&self) {
        static PRINTED: AtomicBool = AtomicBool::new(false);
        if fatal::has_notes() && !PRINTED.swap(true, Ordering::Relaxed) {
            console::print_unlocked(format_args!("{self}\n"));
            let Some(names) = names() else {
                return;
            };
            // Whatever is no code of the kernel has no name.
            let at = self.at.map(|at| at as u64);
            let at = at.into_iter().filter(|&at| text().contains(at));
            // A call that never returns may be the last thing in its function.
            let calls = self.calls().map(|call| call - 1);
            for function in at
                .chain(calls)
                .filter_map(|at| names.at(at))
                .take(MAX_NAMES)
            {
                console::print_unlocked(format_args!("    {}\n", function.name));
            }
        }
    }
}

impl Stop {
    fn words(&self) -> impl Iterator<Item = u64> {
        let link = self.link.map(|link| link as u64);
        link.into_iter().chain(words(self.stack_pointer))
    }

    fn calls(&self) -> impl Iterator<Item = u64> {
        text().calls(self.words()).take(MAX_CALLS)
    }
}

impl fmt::Display for Stop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Epitaph stopped")?;
        if let Some(at) = self.at {
            write!(f, " at {at:#x}")?;
        }
        write(f, self.words())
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

/// The names of the kernel's functions, if its file came with them.
pub(crate) fn names() -> Option<Names<'static>> {
    extern "C" {
        static __names_start: u8;
    }
    let start = &raw const __names_start;
    // SAFETY: the linker script leaves four bytes there. Whoever puts a table in
    // their place makes the segment as long, and the first four bytes of a table
    // say how long that is. Nothing writes to it.
    let table = unsafe {
        let len = Names::len(start.cast::<[u8; 4]>().read());
        core::slice::from_raw_parts(start, len)
    };
    Names::new(table)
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
