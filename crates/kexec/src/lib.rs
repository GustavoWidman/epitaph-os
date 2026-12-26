//! What a kernel decides before it starts another one in its place: whether
//! the file is a kernel that can take over, and what the memory map says to
//! it. The rest is copying, which needs the memory itself.
#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod vdso;

use alloc::vec::Vec;
use core::ops::Range;

use epitaph_boot::{
    elf::{KernelImage, Machine, NOTE_HANDOVER},
    map::{place_for_notes, BOOT_INFO_ROOM, FRAME_NOTE_SIZE},
    memory_type_is_loaded, EfiMemoryDescriptor, BOOT_INFO_VERSION, PAGE_SIZE,
    UEFI_MEMORY_TYPE_CONVENTIONAL,
};
use handover::note::{self, Unfit};

/// Reads the file of a kernel that this one can start: for this CPU, at a
/// kernel's addresses, and with a note that it takes the boot information
/// that this one writes.
pub fn kernel(file: &[u8]) -> Result<KernelImage<'_>, &'static str> {
    let image = KernelImage::parse(file)?;
    if image.machine() != Machine::THIS {
        return Err("the kernel is for another CPU");
    }
    if image.boot_version() != Some(BOOT_INFO_VERSION) {
        return Err("the kernel takes other boot information, or does not say which");
    }
    image.span()?;
    Ok(image)
}

/// Whether the programs of this kernel, with the versions `vdso` of its data
/// page, can go on under the one in `image`, and if not, why.
pub fn takes_programs(image: &KernelImage<'_>, vdso: &[u16], calls: u16) -> Result<(), Unfit> {
    let note = image.note(NOTE_HANDOVER);
    note::check(
        note,
        Machine::THIS.number(),
        FRAME_NOTE_SIZE as u32,
        vdso,
        calls,
    )
}

/// The command line as the loader passes one: its printable ASCII, with `?`
/// for the rest, up to the zero that ends it.
pub fn command_line(text: &[u8]) -> Vec<u8> {
    let printable = |&byte: &u8| match byte {
        b' '..=b'~' => byte,
        _ => b'?',
    };
    let text = text.split(|&byte| byte == 0).next().unwrap_or_default();
    text.iter().map(printable).collect()
}

/// What the machine's memory is once no kernel is in it, in order: what the
/// firmware left to the first one is free, whatever it held then. What the
/// firmware's runtime services need is not.
pub fn without_kernels(map: impl Iterator<Item = EfiMemoryDescriptor>) -> Vec<EfiMemoryDescriptor> {
    let mut map: Vec<_> = map
        .filter(|range| range.page_count != 0)
        .map(|range| {
            let is_free = range.is_usable() || memory_type_is_loaded(range.memory_type);
            EfiMemoryDescriptor {
                memory_type: match is_free {
                    true => UEFI_MEMORY_TYPE_CONVENTIONAL,
                    false => range.memory_type,
                },
                ..range
            }
        })
        .collect();
    map.sort_unstable_by_key(|range| range.physical_start);
    joined(map)
}

/// Some pages that hold a part of the next kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Taken {
    /// What the map says they are.
    pub memory_type: u32,
    pub start: u64,
    pub pages: u64,
}

impl Taken {
    fn end(&self) -> u64 {
        self.start + self.pages * PAGE_SIZE
    }
}

/// `map`, which [`without_kernels`] made, with the pages in `taken` marked as
/// what they hold. Fails if one of them is not free in it, or is there twice.
pub fn with_kernel(
    map: &[EfiMemoryDescriptor],
    mut taken: Vec<Taken>,
) -> Result<Vec<EfiMemoryDescriptor>, &'static str> {
    const NOT_FREE: &str = "the memory of the next kernel is not free in the memory map";
    taken.sort_unstable_by_key(|taken| taken.start);
    let mut taken = taken.into_iter().peekable();
    let mut edited = Vec::with_capacity(map.len() + 2 * taken.len());
    for &range in map {
        if !range.is_usable() {
            edited.push(range);
            continue;
        }
        let mut push = |memory_type: u32, start: u64, end: u64| {
            if start < end {
                edited.push(EfiMemoryDescriptor {
                    memory_type,
                    physical_start: start,
                    page_count: (end - start) / PAGE_SIZE,
                    ..range
                });
            }
        };
        let mut at = range.physical_start;
        while let Some(next) = taken.peek_mut().filter(|next| next.start < range.end()) {
            if next.start < at {
                return Err(NOT_FREE);
            }
            let end = next.end().min(range.end());
            push(range.memory_type, at, next.start);
            push(next.memory_type, next.start, end);
            at = end;
            if next.end() > end {
                // The rest has to be in the next range.
                next.pages = (next.end() - end) / PAGE_SIZE;
                next.start = end;
                break;
            }
            taken.next();
        }
        push(range.memory_type, at, range.end());
    }
    match taken.next() {
        Some(_) => Err(NOT_FREE),
        None => Ok(joined(edited)),
    }
}

/// The addresses that no part of the next kernel may have, so that it finds a
/// place for its notes on frames wherever else its parts are. `kept` is what
/// it cannot have for them anyway. It may note more on a frame than this
/// kernel does: there is room for twice as much if the memory has it. The
/// pages that it keeps behind them matter more than that.
pub fn room_for_notes(map: &[EfiMemoryDescriptor], kept: Vec<Taken>) -> Option<Range<u64>> {
    let map = with_kernel(map, kept).ok()?;
    let pages = [BOOT_INFO_ROOM, 0]
        .into_iter()
        .flat_map(|behind| [2 * FRAME_NOTE_SIZE, FRAME_NOTE_SIZE].map(|size| (size, behind)))
        .find_map(|(size, behind)| place_for_notes(map.iter().copied(), size, behind))?;
    Some(pages.start as u64 * PAGE_SIZE..pages.end as u64 * PAGE_SIZE)
}

/// Joins neighbours that are alike.
fn joined(mut map: Vec<EfiMemoryDescriptor>) -> Vec<EfiMemoryDescriptor> {
    map.dedup_by(|next, last| {
        let alike = next.memory_type == last.memory_type
            && next.attributes == last.attributes
            && next.physical_start == last.end();
        if alike {
            last.page_count += next.page_count;
        }
        alike
    });
    map
}

#[cfg(test)]
mod tests;
