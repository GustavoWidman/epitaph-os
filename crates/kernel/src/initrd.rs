//! The initramfs archive that whoever started the kernel left in memory, in
//! frames the allocator does not own until `release`.

use core::{
    slice,
    sync::atomic::{AtomicU64, Ordering},
};

use epitaph_boot::{BootInfo, BootRange};
use spin::Once;

use crate::mm::{
    frame,
    paging::{self, kernel_root, MapError, PageFlags},
    tlb::{Batch, Scope},
    PhysAddr, VirtAddr, PAGE_SIZE,
};

/// Where it is in memory, and where in the kernel's address space.
struct Archive {
    pieces: &'static [BootRange],
    start: VirtAddr,
}

static ARCHIVE: Once<Archive> = Once::new();
static LEN: AtomicU64 = AtomicU64::new(0);

/// Finds the archive, and maps its pieces next to each other if it has more
/// than one.
pub(crate) fn init(boot_info: &BootInfo) -> Result<(), MapError> {
    let first = PhysAddr::new(boot_info.initrd_ranges_phys).to_virt();
    // SAFETY: that many ranges are there, in frames that the allocator never
    // gets.
    let pieces: &'static [BootRange] =
        unsafe { slice::from_raw_parts(first.as_ptr(), boot_info.initrd_ranges_count as usize) };
    let start = match pieces {
        [] => return Ok(()),
        [piece] => PhysAddr::new(piece.phys).to_virt(),
        _ => map(pieces)?,
    };
    ARCHIVE.call_once(|| Archive { pieces, start });
    let len = pieces.iter().map(|piece| piece.len).sum();
    LEN.store(len, Ordering::Relaxed);
    Ok(())
}

fn map(pieces: &[BootRange]) -> Result<VirtAddr, MapError> {
    let start = paging::reserve_kernel_pages(frames(pieces).count())?;
    for (index, frame) in frames(pieces).enumerate() {
        paging::map(kernel_root(), page_of(start, index), frame, PageFlags::READ)?;
    }
    Ok(start)
}

fn frames(pieces: &[BootRange]) -> impl Iterator<Item = PhysAddr> + '_ {
    pieces.iter().flat_map(|piece| {
        (piece.phys..piece.phys + piece.len)
            .step_by(PAGE_SIZE)
            .map(PhysAddr::new)
    })
}

fn page_of(start: VirtAddr, index: usize) -> VirtAddr {
    VirtAddr::new(start.as_u64() + (index * PAGE_SIZE) as u64)
}

/// The bytes of the archive; empty without an initramfs or after `release`.
pub fn archive() -> &'static [u8] {
    let len = LEN.load(Ordering::Relaxed) as usize;
    match ARCHIVE.get() {
        // SAFETY: that many bytes are mapped there until `release`.
        Some(archive) if len != 0 => unsafe { slice::from_raw_parts(archive.start.as_ptr(), len) },
        _ => &[],
    }
}

/// Hands the archive's frames to the frame allocator.
///
/// # Safety
///
/// No slice from `archive` is used afterwards.
pub unsafe fn release() {
    let Some(archive) = ARCHIVE
        .get()
        .filter(|_| LEN.swap(0, Ordering::Relaxed) != 0)
    else {
        return;
    };
    if archive.pieces.len() > 1 {
        unmap(archive.start, frames(archive.pieces).count());
    }
    frames(archive.pieces).for_each(frame::release_boot_frame);
}

fn unmap(start: VirtAddr, pages: usize) {
    let mut batch = Batch::new(Scope::Kernel);
    for index in 0..pages {
        let page = page_of(start, index);
        paging::unmap(kernel_root(), page).expect("a page of the initramfs went missing");
        batch.page(page);
    }
    batch.flush();
    paging::free_kernel_pages(start, pages);
}
