//! File mappings: the pages of a tmpfs file, mapped straight from the file.
//!
//! A tmpfs file's pages are the page cache. Each is a frame the file holds
//! one reference to; a mapping that maps it holds another. A private
//! mapping maps the file's page read-only and copies it on the first
//! write; a shared mapping maps it writable, so its writes are the file's
//! contents.

use alloc::sync::Arc;
use core::ops::Range;

use abi::{Errno, FallocFlags};
use cgroup::memory::Kind;
use vfs::{ahead::Nearby, same_object, Inode, OpenFile, Page, PageSet, Path};

use super::{
    object::{is_guard, shared_ref, zero_page},
    page_flags, AddressSpace, Backing, Fault, MemoryObject, Resident, Sharing, Traits, Vma,
};
use crate::{
    cgroup::memory,
    mm::{
        paging::{self, Entry, PageFlags},
        swap,
        tlb::{Batch, Scope},
        PhysAddr, VirtAddr, PAGE_SIZE, PHYS_OFFSET,
    },
};

/// The pages of one file, as a mapping sees them.
pub struct FileObject {
    /// What it was mapped through, which stays open while the mapping is
    /// there.
    file: Arc<OpenFile>,
    /// What held the data of the file when it was opened. The pages mapped
    /// stay those though the file moves elsewhere, as one of an overlay
    /// does.
    inode: Arc<dyn Inode>,
    /// Whether the descriptor it was mapped through could write the file.
    writable: bool,
    /// Whether it counts as a shared mapping that may write the file, which
    /// keeps `F_SEAL_WRITE` off until it goes away.
    holds_writes: bool,
    /// The number of the inode.
    serial: u64,
}

impl FileObject {
    /// The pages of `file`, if its data lives in pages a mapping can map.
    /// Whether the description may write the file bounds what a `shared`
    /// mapping may ever store. `ENODEV` for any other file.
    pub fn new(file: Arc<OpenFile>, shared: bool) -> Result<FileObject, Errno> {
        let inode = file.holder().ok_or(Errno::ENODEV)?;
        inode.will_map(shared)?;
        FileObject::of(file, inode)
    }

    /// The pages of `inode`, which is to be mapped through `file`.
    fn of(file: Arc<OpenFile>, inode: Arc<dyn Inode>) -> Result<FileObject, Errno> {
        if let Err(Errno::ENODEV) = inode.with_page(0, false, &mut |_| {}) {
            return Err(Errno::ENODEV);
        }
        let tag = inode.tag();
        debug_assert!(tag.is_some(), "a file with pages has a tag");
        let serial = tag.ok_or(Errno::ENODEV)?.serial.get();
        Ok(FileObject {
            inode,
            writable: file.access().is_some_and(|access| access.writable()),
            file,
            holds_writes: false,
            serial,
        })
    }

    fn path(&self) -> &Path {
        self.file.path().expect("a mapped file has a path")
    }

    /// Makes `call` as the filesystem would that the file was opened in, which
    /// may be above that of the inode.
    fn as_filesystem<T>(&self, mut call: impl FnMut() -> T) -> T {
        let mut result = None;
        let filesystem = self.path().filesystem();
        filesystem.as_itself(&mut || result = Some(call()));
        result.expect("a filesystem makes the call")
    }

    /// Makes this object the pages of a shared mapping that may write the
    /// file. A file sealed against writes refuses with `EPERM`.
    pub fn hold_writes(&mut self) -> Result<(), Errno> {
        if self.writable && !self.holds_writes {
            self.inode.map_writable()?;
            self.holds_writes = true;
        }
        Ok(())
    }

    /// The pages of `file` as programs mapped them under the last kernel, which
    /// `takes_stores` of theirs if they share them.
    pub fn go_on(file: Arc<OpenFile>, takes_stores: bool) -> Result<FileObject, Errno> {
        let inode = file.holder().ok_or(Errno::ENODEV)?;
        inode.will_map_again(takes_stores)?;
        let mut object = FileObject::of(file, inode)?;
        object.writable = takes_stores;
        if takes_stores {
            object.inode.map_writable_again()?;
            object.holds_writes = true;
        }
        Ok(object)
    }

    /// Makes this object one that can never write the file.
    pub fn read_only(&mut self) {
        self.writable = false;
    }
}

impl Drop for FileObject {
    fn drop(&mut self) {
        if self.holds_writes {
            self.inode.unmap_writable();
        }
    }
}

impl MemoryObject for FileObject {
    fn serial(&self) -> u64 {
        self.serial
    }

    fn grows(&self) -> bool {
        true
    }

    fn frame(&self, index: u64, create: bool) -> Result<PhysAddr, Fault> {
        let mut frame = None;
        let found = self.inode.with_page(index, create, &mut |page| {
            frame = page.map(|page| shared_ref(page_frame(page)));
        });
        match found {
            Ok(()) => Ok(frame.unwrap_or_else(|| shared_ref(zero_page()))),
            Err(Errno::EAGAIN) => Err(Fault::Missing),
            Err(Errno::ENOMEM) => Err(Fault::OutOfMemory),
            Err(_) => Err(Fault::Bus),
        }
    }

    fn will_run(&self) {
        self.inode.will_run();
    }

    fn load(&self, index: u64, nearby: Nearby) -> Result<(), Fault> {
        match self.as_filesystem(|| self.inode.load_page(index, nearby)) {
            Ok(()) => Ok(()),
            Err(Errno::ENOMEM) => Err(Fault::OutOfMemory),
            Err(_) => Err(Fault::Bus),
        }
    }

    fn reads_on(&self, mapped: &Range<u64>) -> bool {
        self.inode.reads_on(mapped)
    }

    fn read_on(&self, mapped: &Range<u64>) {
        self.inode.read_on(mapped);
    }

    fn frames_in(&self, range: Range<u64>, visit: &mut dyn FnMut(u64, PhysAddr)) {
        let _ = self
            .inode
            .with_pages(range, &mut |index, page| visit(index, page_frame(page)));
    }

    fn tracks_writes(&self) -> bool {
        self.inode.tracks_writes()
    }

    fn page_writable(&self, index: u64) -> bool {
        self.inode.page_writable(index)
    }

    fn page_stored(&self, index: u64) -> bool {
        self.inode.page_stored(index)
    }

    fn prepare_write(&self, index: u64) -> Result<(), Fault> {
        match self.as_filesystem(|| self.inode.page_mkwrite(index)) {
            Ok(()) => Ok(()),
            Err(Errno::ENOMEM) => Err(Fault::OutOfMemory),
            Err(_) => Err(Fault::Bus),
        }
    }

    fn ready_ahead(&self, pages: Range<u64>) {
        self.as_filesystem(|| self.inode.ready_ahead(pages.clone()));
    }

    fn punch(&self, range: Range<u64>) -> Result<(), Errno> {
        // Of a file that got the flag after it was mapped.
        if self.path().has_flag(vfs::flags::PROTECTED) {
            return Err(Errno::EPERM);
        }
        let page = PAGE_SIZE as u64;
        let len = (range.end - range.start).saturating_mul(page);
        let mode = FallocFlags::FALLOC_FL_PUNCH_HOLE | FallocFlags::FALLOC_FL_KEEP_SIZE;
        self.inode.fallocate(mode, range.start * page, len)
    }

    fn will_need(&self, range: Range<u64>) {
        self.inode.will_need(range);
    }

    fn file(&self) -> Option<&Path> {
        Some(self.path())
    }

    fn open_file(&self) -> Option<&Arc<OpenFile>> {
        Some(&self.file)
    }

    fn inode(&self) -> Option<&Arc<dyn Inode>> {
        Some(&self.inode)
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
        self.forget(|object| is_of(object, inode), pages..u64::MAX, true);
    }

    /// Unmaps the pages of `range` that the mappings of `object`, or of the
    /// same file, map. Private copies stay: the object never had them.
    pub fn punched(&mut self, object: &Arc<dyn MemoryObject>, range: Range<u64>) {
        match object.inode() {
            Some(inode) => self.file_punched(inode, range),
            None => self.forget(
                |other| core::ptr::addr_eq(Arc::as_ptr(object), Arc::as_ptr(other)),
                range,
                false,
            ),
        }
    }

    /// Unmaps the pages of `range` of the file `inode`, which it does not
    /// have any more, but no private copies.
    pub fn file_punched(&mut self, inode: &Arc<dyn Inode>, range: Range<u64>) {
        self.forget(|object| is_of(object, inode), range, false);
    }

    /// Unmaps the pages of `range` of the objects that `wanted` picks, and,
    /// with `copies`, the private copies made of them.
    fn forget(
        &mut self,
        wanted: impl Fn(&Arc<dyn MemoryObject>) -> bool,
        range: Range<u64>,
        copies: bool,
    ) {
        let mut gone = Resident::default();
        let mut batch = Batch::new(Scope::User(self.root()));
        for vma in self.vmas() {
            let Backing::Object { object, first_page } = &vma.backing else {
                continue;
            };
            let at = |index: u64| {
                let page = index.saturating_sub(*first_page).min(vma.pages());
                VirtAddr::new(vma.start.as_u64() + page * PAGE_SIZE as u64)
            };
            let (start, end) = (at(range.start), at(range.end));
            if start >= end || !wanted(object) {
                continue;
            }
            paging::entries(self.root().table(), start, end, |place| {
                let leaf = match place {
                    Entry::Page(leaf) => leaf,
                    // Only a private copy goes to swap.
                    Entry::Swapped(swapped) => {
                        if copies {
                            swap::free(swapped.clear());
                        }
                        return;
                    }
                };
                let frame = leaf.frame();
                let copy = memory::kind_of(frame) == Some(Kind::Private) || is_guard(frame);
                if copies || !copy {
                    batch.page(leaf.virt);
                    gone.count(frame);
                    batch.release(leaf.unmap());
                }
            });
        }
        drop(batch);
        self.counts.take(gone);
    }
}

impl AddressSpace {
    /// Maps the pages of `indexes` of `inode` read-only in every shared
    /// mapping of it here, so the next store to one faults and readies it
    /// again: writeback calls it before it writes the pages.
    pub fn write_protect_file(&mut self, inode: &Arc<dyn Inode>, indexes: &PageSet) {
        let mut batch = Batch::new(Scope::User(self.root()));
        for vma in self.vmas() {
            let Backing::Object { object, first_page } = &vma.backing else {
                continue;
            };
            if vma.sharing != Sharing::Shared || !is_of(object, inode) {
                continue;
            }
            let pages = (vma.end.as_u64() - vma.start.as_u64()) / PAGE_SIZE as u64;
            for index in indexes.runs(*first_page..first_page + pages).flatten() {
                let virt =
                    VirtAddr::new(vma.start.as_u64() + (index - first_page) * PAGE_SIZE as u64);
                if let Some((_, flags)) = paging::query(self.root().table(), virt) {
                    if flags.contains(PageFlags::WRITE) {
                        let flags = page_flags(vma.protection, false);
                        let _ = paging::protect(self.root().table(), virt, flags);
                        batch.page(virt);
                    }
                }
            }
        }
    }

    /// Adds the pages of the file `inode` that `mlock` keeps in memory here
    /// to `pages`.
    pub fn locked_of(&self, inode: &Arc<dyn Inode>, pages: &mut PageSet) {
        for vma in self.vmas() {
            let Backing::Object { object, first_page } = &vma.backing else {
                continue;
            };
            if vma.traits.contains(Traits::LOCKED) && is_of(object, inode) {
                pages.insert(*first_page..first_page + vma.pages());
            }
        }
    }

    /// Calls `visit` with the number in `pages`, which are in order, of each
    /// page of the file `inode` that is mapped here, with its mapping, where
    /// that is and whether a store to it would fault. Copies that private
    /// mappings made of a page are not it.
    fn each_mapped(
        &self,
        inode: &Arc<dyn Inode>,
        pages: &[(u64, Arc<Page>)],
        mut visit: impl FnMut(usize, &Vma, VirtAddr, bool),
    ) {
        let table = self.root().table();
        for vma in self.vmas() {
            let Backing::Object { object, first_page } = &vma.backing else {
                continue;
            };
            if !is_of(object, inode) {
                continue;
            }
            let end = first_page + vma.pages();
            let from = pages.partition_point(|(index, _)| index < first_page);
            let within = pages[from..].iter().take_while(|(index, _)| *index < end);
            for (at, (index, page)) in within.enumerate() {
                let virt =
                    VirtAddr::new(vma.start.as_u64() + (index - first_page) * PAGE_SIZE as u64);
                if let Some((found, flags)) = paging::query(table, virt) {
                    if found == page_frame(page) {
                        visit(from + at, vma, virt, !flags.contains(PageFlags::WRITE));
                    }
                }
            }
        }
    }

    /// Notes in `used` which of `pages` of the file `inode`, which are in
    /// order, were used here since the last look, are locked or may be
    /// stored to.
    pub fn age_file(
        &mut self,
        inode: &Arc<dyn Inode>,
        pages: &[(u64, Arc<Page>)],
        used: &mut [bool],
    ) {
        let table = self.root().table();
        self.each_mapped(inode, pages, |at, vma, virt, is_read_only| {
            used[at] |= self.root().guest_used(virt) | paging::take_young(table, virt)
                || !is_read_only
                || vma.traits.contains(Traits::LOCKED);
        });
    }

    /// Whether the file `inode` is mapped here.
    pub fn maps_file(&self, inode: &Arc<dyn Inode>) -> bool {
        self.vmas().any(|vma| match &vma.backing {
            Backing::Object { object, .. } => is_of(object, inode),
            Backing::Anonymous => false,
        })
    }

    /// Unmaps `pages` of the file `inode`, which are in order, wherever
    /// they are mapped, nobody may store to them and `mlock` does not keep
    /// them. The next access maps them again.
    pub fn unmap_file(&mut self, inode: &Arc<dyn Inode>, pages: &[(u64, Arc<Page>)]) {
        let table = self.root().table();
        let mut gone = Resident::default();
        let mut batch = Batch::new(Scope::User(self.root()));
        self.each_mapped(inode, pages, |at, vma, virt, is_read_only| {
            let may_go = is_read_only && !vma.traits.contains(Traits::LOCKED);
            if may_go && paging::unmap(table, virt).is_ok() {
                let frame = page_frame(&pages[at].1);
                batch.page(virt);
                gone.count(frame);
                batch.release(frame);
            }
        });
        drop(batch);
        self.counts.take(gone);
    }
}

/// Whether `object` is the pages of the file `inode`.
fn is_of(object: &Arc<dyn MemoryObject>, inode: &Arc<dyn Inode>) -> bool {
    object.inode().is_some_and(|held| same_object(held, inode))
}
