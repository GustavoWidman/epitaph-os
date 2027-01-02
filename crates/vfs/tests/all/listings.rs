//! Listings in pieces of a directory where names share their positions.

use crate::common;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::thread;

use abi::OpenFlags;
use common::{getdents, World};
use vfs::{
    Dev, DirEntry, Errno, FileSystem, FileType, Inode, Listing, Metadata, MountFlags, NameLock,
    OpenFile, Result, SetAttr, Whence, LISTING_END,
};

/// A directory with `names` names, `alike` of them at each position.
#[derive(Clone, Copy)]
struct Dir {
    names: usize,
    alike: usize,
}

impl FileSystem for Dir {
    fn root(&self) -> Arc<dyn Inode> {
        Arc::new(*self)
    }

    fn name_lock(&self) -> Option<&NameLock> {
        None
    }

    fn dev(&self) -> Dev {
        Dev::new(0, 99)
    }

    fn name(&self) -> &'static str {
        "alike"
    }
}

impl Inode for Dir {
    fn metadata(&self) -> Metadata {
        Metadata::kept_by_kernel(1, FileType::Directory, 0o755)
    }

    fn setattr(&self, _attr: &SetAttr) -> Result<()> {
        Err(Errno::EROFS)
    }

    fn lookup(&self, name: &[u8]) -> Result<Arc<dyn Inode>> {
        match name {
            b"file" => Ok(Arc::new(File)),
            _ => Err(Errno::ENOENT),
        }
    }

    fn readdir(&self, cookie: u64, emit: &mut dyn FnMut(DirEntry<'_>) -> bool) -> Result<()> {
        self.readdir_from(&mut Listing::default(), cookie, emit)
    }

    fn readdir_from(
        &self,
        listing: &mut Listing,
        cookie: u64,
        emit: &mut dyn FnMut(DirEntry<'_>) -> bool,
    ) -> Result<()> {
        let position = |i: usize| (i / self.alike) as u64;
        let first = match std::str::from_utf8(&listing.after).unwrap().parse() {
            Ok(after) if position(after) == cookie => after + 1,
            _ => (cookie as usize).saturating_mul(self.alike),
        };
        for i in first..self.names {
            let name = i.to_string();
            let last = i + 1 == self.names || position(i + 1) != position(i);
            let entry = DirEntry {
                ino: i as u64 + 2,
                file_type: Some(FileType::Regular),
                name: name.as_bytes(),
                next: position(i) + u64::from(last),
            };
            if !emit(entry) {
                break;
            }
        }
        Ok(())
    }

    fn listing_end(&self) -> Option<u64> {
        Some(LISTING_END)
    }
}

/// A file that says of the end of its listing what the directories do.
struct File;

impl File {
    const SIZE: u64 = 700;
}

impl Inode for File {
    fn metadata(&self) -> Metadata {
        Metadata {
            size: File::SIZE,
            ..Metadata::kept_by_kernel(2, FileType::Regular, 0o644)
        }
    }

    fn setattr(&self, _attr: &SetAttr) -> Result<()> {
        Err(Errno::EROFS)
    }

    fn listing_end(&self) -> Option<u64> {
        Some(LISTING_END)
    }
}

fn mounted(dir: Dir) -> World {
    let world = World::new();
    world.mkdir("/on").unwrap();
    let at = world.lookup("/on").unwrap();
    let flags = MountFlags::default();
    world.mounts.mount(&at, Arc::new(dir), flags).unwrap();
    world
}

fn open(dir: Dir) -> Arc<OpenFile> {
    let world = mounted(dir);
    let fd = world.open("/on", OpenFlags::O_DIRECTORY, 0).unwrap();
    world.file(fd)
}

/// The numbers of the names from where `file` is, `len` bytes at a time.
fn rest(file: &OpenFile, len: usize) -> Vec<usize> {
    let mut all = Vec::new();
    loop {
        let records = getdents(file, len).unwrap();
        if records.is_empty() {
            return all;
        }
        all.extend(
            records
                .iter()
                .filter_map(|record| record.name.parse::<usize>().ok()),
        );
        assert!(all.len() < 1000, "the listing goes on for ever");
    }
}

/// Room for one name, for a few, and for all.
const ROOMS: [usize; 4] = [24, 72, 200, 1 << 16];

#[test]
fn names_at_one_position_are_listed_once_however_small_the_buffer() {
    for alike in [1, 2, 7, 60] {
        for len in ROOMS {
            let file = open(Dir { names: 60, alike });
            let all: Vec<_> = (0..60).collect();
            assert_eq!(rest(&file, len), all, "{alike} alike, {len} bytes");
            assert_eq!(rest(&file, len), [], "{alike} alike, {len} bytes");
            file.seek(0, Whence::Set).unwrap();
            assert_eq!(rest(&file, len), all, "{alike} alike, {len} bytes, again");
        }
    }
}

#[test]
fn the_end_of_a_listing_is_a_position() {
    let file = open(Dir {
        names: 10,
        alike: 2,
    });
    let records = getdents(&file, 4096).unwrap();
    assert_eq!(records.last().unwrap().off, i64::MAX);
    assert_eq!(file.seek(0, Whence::Cur), Ok(i64::MAX as u64));
    assert_eq!(file.seek(1, Whence::Cur), Err(Errno::EINVAL));
    file.seek(0, Whence::Set).unwrap();
    assert_eq!(file.seek(0, Whence::End), Ok(i64::MAX as u64));
    assert_eq!(file.seek(1, Whence::End), Err(Errno::EINVAL));
    assert_eq!(rest(&file, 4096), []);
    // An empty one ends as well.
    let empty = open(Dir { names: 0, alike: 1 });
    assert_eq!(getdents(&empty, 4096).unwrap()[1].off, i64::MAX);
    assert_eq!(getdents(&empty, 4096).unwrap(), []);
}

#[test]
fn a_file_ends_where_its_data_do() {
    let world = mounted(Dir { names: 1, alike: 1 });
    let fd = world.open("/on/file", OpenFlags::O_RDONLY, 0).unwrap();
    let file = world.file(fd);
    assert_eq!(file.seek(0, Whence::End), Ok(File::SIZE));
    assert_eq!(file.seek(0, Whence::Data), Ok(0));
    assert_eq!(file.seek(0, Whence::Hole), Ok(File::SIZE));
    assert_eq!(
        file.seek(File::SIZE as i64, Whence::Data),
        Err(Errno::ENXIO)
    );
}

#[test]
fn threads_that_share_an_open_directory_share_its_names() {
    for len in ROOMS {
        let file = open(Dir {
            names: 200,
            alike: 9,
        });
        let mut names = thread::scope(|scope| {
            let readers = [(); 4].map(|()| scope.spawn(|| rest(&file, len)));
            readers.map(|reader| reader.join().unwrap()).concat()
        });
        names.sort();
        assert_eq!(names, (0..200).collect::<Vec<_>>(), "{len} bytes");
    }
}

/// A program that goes away and comes back without a read in between goes on
/// where it was.
#[test]
fn a_listing_goes_on_after_a_seek_and_one_back() {
    for alike in [1, 7, 60] {
        let file = open(Dir { names: 60, alike });
        let mut names = Vec::new();
        loop {
            let records = getdents(&file, 72).unwrap();
            if records.is_empty() {
                break;
            }
            names.extend(
                records
                    .iter()
                    .filter_map(|record| record.name.parse::<usize>().ok()),
            );
            let at = file.seek(0, Whence::Cur).unwrap();
            file.seek(0, Whence::Set).unwrap();
            file.seek(at as i64, Whence::Set).unwrap();
        }
        assert_eq!(names, (0..60).collect::<Vec<_>>(), "{alike} alike");
    }
}

/// Where a program goes back to a position, it gets every name there.
#[test]
fn a_seek_to_a_position_misses_none_of_its_names() {
    let file = open(Dir {
        names: 60,
        alike: 7,
    });
    let records = getdents(&file, 1 << 16).unwrap();
    for (i, record) in records[2..].iter().enumerate() {
        file.seek(record.off, Whence::Set).unwrap();
        let names: BTreeSet<_> = rest(&file, 72).into_iter().collect();
        let missing: Vec<_> = (i + 1..60).filter(|name| !names.contains(name)).collect();
        assert_eq!(missing, [], "after {i}");
    }
}
