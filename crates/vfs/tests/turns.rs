//! What takes long lets others have their turn.

use std::cell::RefCell;
use std::sync::Arc;

use abi::{FallocFlags, Seals, Timespec};
use vfs::{tmpfs::Tmpfs, Dev, Host, Inode, SetAttr, WriteAt, PAGE_SIZE};

const PAGE: u64 = PAGE_SIZE as u64;
const PAGES: u64 = 5000;

/// The sectors that a page takes in `blocks`.
const SECTORS: u64 = PAGE / 512;

thread_local! {
    static FILE: RefCell<Option<Arc<dyn Inode>>> = const { RefCell::new(None) };
    /// The size and the pages of `FILE` that each turn of the others found.
    static SEEN: RefCell<Vec<(u64, u64)>> = const { RefCell::new(Vec::new()) };
}

struct Clock;

impl Host for Clock {
    fn now(&self) -> Timespec {
        Timespec::default()
    }
}

/// What others do in their turn. They would wait for a file that is held.
fn look() {
    FILE.with_borrow(|file| {
        let meta = file.as_ref().expect("a file").metadata();
        SEEN.with_borrow_mut(|seen| seen.push((meta.size, meta.blocks / SECTORS)));
    });
}

/// A file of `PAGES` pages, each full of its number, and who looks at it.
fn watched() -> Arc<dyn Inode> {
    vfs::set_pause(look);
    let fs = Tmpfs::new(Dev::new(0, 9), Arc::new(Clock), 0o755);
    let file = fs.unnamed_file(0o600, 0, 0, true, Seals::empty()).unwrap();
    for page in 0..PAGES {
        let at = WriteAt::Offset(page * PAGE);
        file.write_at(at, &[page as u8 | 1; PAGE_SIZE]).unwrap();
    }
    FILE.set(Some(file.clone()));
    SEEN.take();
    file
}

fn resize(file: &Arc<dyn Inode>, size: u64) {
    let attr = SetAttr {
        size: Some(size),
        ..SetAttr::default()
    };
    file.setattr(&attr).unwrap();
}

fn pages(file: &Arc<dyn Inode>) -> u64 {
    file.metadata().blocks / SECTORS
}

fn byte(file: &Arc<dyn Inode>, offset: u64) -> u8 {
    let mut byte = [0xff];
    assert_eq!(file.read_at(offset, &mut byte), Ok(1));
    byte[0]
}

/// Every turn finds the size `size` and fewer pages than the one before, but
/// not many fewer.
fn check_turns(size: u64) {
    let seen = SEEN.take();
    let mut before = PAGES;
    assert!(seen.len() > 1, "{seen:?}");
    for (found, left) in seen {
        assert_eq!(found, size);
        assert!(left < before && before - left <= 1024, "{left} of {before}");
        before = left;
    }
}

#[test]
fn a_truncate_of_many_pages_lets_others_have_their_turn() {
    let file = watched();
    resize(&file, PAGE + 1);
    check_turns(PAGE + 1);
    assert_eq!(pages(&file), 2);
    // Nothing of what was there comes back.
    resize(&file, PAGES * PAGE);
    assert_eq!(byte(&file, PAGE), 1);
    for at in [PAGE + 1, 2 * PAGE, (PAGES - 1) * PAGE] {
        assert_eq!(byte(&file, at), 0);
    }
    assert_eq!(pages(&file), 2);
}

#[test]
fn a_hole_of_many_pages_lets_others_have_their_turn() {
    let file = watched();
    let punch = FallocFlags::FALLOC_FL_PUNCH_HOLE | FallocFlags::FALLOC_FL_KEEP_SIZE;
    let (start, end) = (PAGE + 1, (PAGES - 1) * PAGE - 1);
    file.fallocate(punch, start, end - start).unwrap();
    check_turns(PAGES * PAGE);
    assert_eq!(pages(&file), 4);
    for (at, there) in [
        (start - 1, true),
        (start, false),
        (end - 1, false),
        (end, true),
    ] {
        assert_eq!(byte(&file, at) != 0, there, "{at}");
    }
}

#[test]
fn a_change_of_few_pages_takes_one_turn() {
    let file = watched();
    resize(&file, (PAGES - 1000) * PAGE);
    assert_eq!(SEEN.take(), []);
    assert_eq!(pages(&file), PAGES - 1000);
}
