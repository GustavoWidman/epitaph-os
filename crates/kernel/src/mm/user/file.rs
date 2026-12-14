//! File mappings: the pages of a tmpfs file, mapped straight from the file.
//!
//! A tmpfs file's pages are the page cache. Each is a frame the file holds
//! one reference to; a mapping that maps it holds another. A private
//! mapping maps the file's page read-only and copies it on the first
//! write; a shared mapping maps it writable, so its writes are the file's
//! contents.

use alloc::{collections::BTreeSet, sync::Arc, vec::Vec};
use core::ops::Range;

use abi::Errno;
use vfs::{Inode, Page, Path};

use super::{
    object::{shared_ref, zero_page},
    page_flags, AddressSpace, Backing, Fault, MemoryObject, Sharing,
};
use crate::mm::{
    paging::{self, PageFlags},
    tlb, PhysAddr, VirtAddr, PAGE_SIZE, PHYS_OFFSET,
};

/// The pages of one file, as a mapping sees them.
pub struct FileObject {
    path: Path,
    /// Whether the descriptor it was mapped through could write the file.
    writable: bool,
    /// Whether it counts as a shared mapping that may write the file, which
    /// keeps `F_SEAL_WRITE` off until it goes away.
    holds_writes: bool,
}

impl FileObject {
    /// The file `path` names, if its data lives in pages a mapping can map.
    /// `writable` says whether the descriptor behind the mapping may write
    /// the file, which bounds what a shared mapping may ever store.
    pub fn new(path: Path, writable: bool) -> Option<FileObject> {
        match path.inode().with_page(0, false, &mut |_| {}) {
            Err(Errno::ENODEV) => None,
            _ => Some(FileObject {
                path,
                writable,
                holds_writes: false,
            }),
        }
    }

    /// Makes this object the pages of a shared mapping that may write the
    /// file. A file sealed against writes refuses with `EPERM`.
    pub fn hold_writes(&mut self) -> Result<(), Errno> {
        if self.writable && !self.holds_writes {
            self.path.inode().map_writable()?;
            self.holds_writes = true;
        }
        Ok(())
    }

    /// Makes this object one that can never write the file.
    pub fn read_only(&mut self) {
        self.writable = false;
    }
}

impl Drop for FileObject {
    fn drop(&mut self) {
        if self.holds_writes {
            self.path.inode().unmap_writable();
        }
    }
}

impl MemoryObject for FileObject {
    fn frame(&self, index: u64, create: bool) -> Result<PhysAddr, Fault> {
        let mut frame = None;
        let found = self.path.inode().with_page(index, create, &mut |page| {
            frame = page.map(|page| shared_ref(page_frame(page)));
        });
        match found {
            Ok(()) => Ok(frame.unwrap_or_else(|| shared_ref(zero_page()))),
            Err(Errno::EAGAIN) => Err(Fault::Missing),
            Err(Errno::ENOMEM) => Err(Fault::OutOfMemory),
            Err(_) => Err(Fault::Bus),
        }
    }

    fn load(&self, index: u64) -> Result<(), Fault> {
        match self.path.inode().load_page(index) {
            Ok(()) => Ok(()),
            Err(Errno::ENOMEM) => Err(Fault::OutOfMemory),
            Err(_) => Err(Fault::Bus),
        }
    }

    fn frames_in(&self, range: Range<u64>, visit: &mut dyn FnMut(u64, PhysAddr)) {
        let _ = self
            .path
            .inode()
            .with_pages(range, &mut |index, page| visit(index, page_frame(page)));
    }

    fn tracks_writes(&self) -> bool {
        self.path.inode().tracks_writes()
    }

    fn page_writable(&self, index: u64) -> bool {
        self.path.inode().page_writable(index)
    }

    fn prepare_write(&self, index: u64) -> Result<(), Fault> {
        match self.path.inode().page_mkwrite(index) {
            Ok(()) => Ok(()),
            Err(Errno::ENOMEM) => Err(Fault::OutOfMemory),
            Err(_) => Err(Fault::Bus),
        }
    }

    fn file(&self) -> Option<&Path> {
        Some(&self.path)
    }

    fn writable(&self) -> bool {
        self.writable
    }
}

/// The frame of a page, which the kernel heap allocated whole.
fn page_frame(page: &Page) -> PhysAddr {
    PhysAddr::new(page.as_ptr() as u64 - PHYS_OFFSET)
}

impl AddressSpace {
    /// Unmaps every page of `inode` at or past `pages` from the mappings
    /// of it, private copies included, so that touching one faults again
    /// and finds the file's end: `SIGBUS`, as after a truncate on Linux.
    pub fn file_truncated(&mut self, inode: &Arc<dyn Inode>, pages: u64) {
        let mut ranges = Vec::new();
        for vma in self.vmas() {
            let Backing::Object { object, first_page } = &vma.backing else {
                continue;
            };
            if !object
                .file()
                .is_some_and(|file| same_inode(file.inode(), inode))
            {
                continue;
            }
            let vma_pages = (vma.end.as_u64() - vma.start.as_u64()) / PAGE_SIZE as u64;
            let cut = pages.saturating_sub(*first_page).min(vma_pages);
            if cut < vma_pages {
                ranges.push((vma.start.as_u64() + cut * PAGE_SIZE as u64, vma.end));
            }
        }
        for (start, end) in ranges {
            super::release_pages(self.root(), VirtAddr::new(start), end);
        }
    }
}

impl AddressSpace {
    /// Maps the pages of `indexes` of `inode` read-only in every shared
    /// mapping of it here, so the next store to one faults and readies it
    /// again: writeback calls it before it writes the pages.
    pub fn write_protect_file(&mut self, inode: &Arc<dyn Inode>, indexes: &BTreeSet<u64>) {
        let mut batch = tlb::Batch::new(self.root());
        for vma in self.vmas() {
            let Backing::Object { object, first_page } = &vma.backing else {
                continue;
            };
            if vma.sharing != Sharing::Shared
                || !object
                    .file()
                    .is_some_and(|file| same_inode(file.inode(), inode))
            {
                continue;
            }
            let pages = (vma.end.as_u64() - vma.start.as_u64()) / PAGE_SIZE as u64;
            for &index in indexes.range(*first_page..first_page + pages) {
                let virt =
                    VirtAddr::new(vma.start.as_u64() + (index - first_page) * PAGE_SIZE as u64);
                if let Some((_, flags)) = paging::query(self.root(), virt) {
                    if flags.contains(PageFlags::WRITE) {
                        let _ =
                            paging::protect(self.root(), virt, page_flags(vma.protection, false));
                        batch.page(virt);
                    }
                }
            }
        }
    }
}

fn same_inode(a: &Arc<dyn Inode>, b: &Arc<dyn Inode>) -> bool {
    core::ptr::addr_eq(Arc::as_ptr(a), Arc::as_ptr(b))
}
