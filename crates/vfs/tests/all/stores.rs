//! What an inode answers when a store through a shared mapping reaches one of
//! its pages.

use std::sync::atomic::{AtomicBool, Ordering};

use vfs::{Errno, FileType, Inode, Metadata, Result, SetAttr};

/// A file of one page that has to hear of a store before it takes it.
#[derive(Default)]
struct OnDisk {
    is_dirty: AtomicBool,
}

impl Inode for OnDisk {
    fn metadata(&self) -> Metadata {
        Metadata::kept_by_kernel(1, FileType::Regular, 0o666)
    }

    fn setattr(&self, _attr: &SetAttr) -> Result<()> {
        Err(Errno::EPERM)
    }

    fn tracks_writes(&self) -> bool {
        true
    }

    fn page_writable(&self, _index: u64) -> bool {
        self.is_dirty.load(Ordering::Relaxed)
    }

    fn page_mkwrite(&self, _index: u64) -> Result<()> {
        self.is_dirty.store(true, Ordering::Relaxed);
        Ok(())
    }
}

struct InMemory;

impl Inode for InMemory {
    fn metadata(&self) -> Metadata {
        Metadata::kept_by_kernel(2, FileType::Regular, 0o666)
    }

    fn setattr(&self, _attr: &SetAttr) -> Result<()> {
        Err(Errno::EPERM)
    }
}

#[test]
fn a_clean_page_takes_no_stores_before_the_file_hears_of_them() {
    let file = OnDisk::default();
    assert!(!file.page_stored(0));
    file.page_mkwrite(0).unwrap();
    assert!(file.page_stored(0));
}

#[test]
fn a_file_in_memory_takes_every_store() {
    assert!(InMemory.page_stored(0));
}
