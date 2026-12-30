//! Whether filesystems in memory are whole: each name leads to an inode, each
//! inode has as many names as it says, and each directory is below the root.

use alloc::vec::Vec;

use super::{check_synchrony, each, mounts::filesystem_of, rising, Checked, NO_OBJECT};
use crate::{
    order::sort_by_key,
    parts::{
        Contents, FileTime, MemoryAttribute, MemoryAttributes, MemoryFilesystem, MemoryInode,
        MemoryInodes, MemoryName, MemoryNames, MemoryNode, Owned,
    },
    section::Section,
    Error, Record, Why,
};

/// All `F_SEAL_*`.
const SEALS: u32 = 0x3f;
/// The inode flags of a file in memory: `IMMUTABLE`, `APPEND`, `NODUMP` and
/// `NOATIME`.
const FLAGS: u32 = 0xf0;
const HUGE: &[u8] = b"hugetlbfs";
/// `NAME_MAX`.
pub const LONGEST_NAME: usize = 255;

pub fn check(record: &Record) -> Result<(), Error> {
    rising(&record.memory_filesystems, |at| at.number)?;
    each(&record.memory_filesystems, |at| {
        check_synchrony(at.synchrony)?;
        match at.huge.is_some() == (at.kind.0 == HUGE) {
            true => Ok(()),
            false => Err("huge pages where there are none, or none"),
        }
    })?;
    let mut tree = Tree::of(record)?;
    let inodes = |why: Why| why.of(MemoryInodes::NAME);
    tree.check_inodes().map_err(|why| inodes(Why::Value(why)))?;
    tree.check_objects().map_err(inodes)?;
    let names = |why: Why| why.of(MemoryNames::NAME);
    tree.check_names().map_err(|why| names(Why::Value(why)))?;
    tree.check_doubles().map_err(names)?;
    tree.check_links().map_err(|why| inodes(Why::Value(why)))?;
    tree.check_attributes()
        .map_err(|why| Why::Value(why).of(MemoryAttributes::NAME))
}

/// Whether each file in memory that something names or watches is there, once
/// the rest has passed its checks. What a disk has is known to whoever mounts
/// it.
pub fn check_who_is_named(record: &Record) -> Result<(), Error> {
    each(&record.named_files, |file| match file.inode {
        Some(inode) => may_have(record, filesystem_of(record, file.mounted)?, inode),
        None => Ok(()),
    })?;
    each(&record.watches, |own| {
        let mut watches = own.watches.iter();
        watches.try_for_each(|watch| may_have(record, watch.filesystem, watch.inode))
    })
}

fn may_have(record: &Record, filesystem: u32, inode: u64) -> Checked {
    if super::find(&record.memory_filesystems, |at| at.number, filesystem).is_none() {
        return Ok(());
    }
    let sections = &record.memory_inodes;
    let next = sections.partition_point(|section| {
        let first = section.inodes.first().map_or(0, |first| first.inode);
        (section.filesystem, first) <= (filesystem, inode)
    });
    let section = next.checked_sub(1).map(|at| &sections[at]);
    let section = section.filter(|section| section.filesystem == filesystem);
    let own = section.and_then(|section| {
        let inodes = &section.inodes;
        inodes.binary_search_by_key(&inode, |own| own.inode).ok()
    });
    own.map(drop).ok_or("no such inode")
}

struct Tree<'a> {
    record: &'a Record,
    /// All inodes, after the filesystem of each.
    inodes: Vec<(u32, &'a MemoryInode)>,
    /// What the names say of each.
    seen: Vec<Seen>,
}

#[derive(Clone, Default)]
struct Seen {
    /// The names it has, those in it, and how many of those are directories.
    names: u32,
    entries: u32,
    directories: u32,
    way: Way,
}

/// What is known of the way from a directory up to the root.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Way {
    #[default]
    Unknown,
    /// The search is on it.
    Searched,
    Ends,
}

impl<'a> Tree<'a> {
    fn of(record: &'a Record) -> Result<Self, Error> {
        let sections = &record.memory_inodes;
        let count = sections.iter().map(|section| section.inodes.len()).sum();
        let (mut inodes, mut seen) = (Vec::new(), Vec::new());
        inodes
            .try_reserve_exact(count)
            .and_then(|()| seen.try_reserve_exact(count))
            .map_err(|_| Why::NoMemory.of(MemoryInodes::NAME))?;
        for section in sections {
            inodes.extend(section.inodes.iter().map(|at| (section.filesystem, at)));
        }
        seen.resize(count, Seen::default());
        Ok(Self {
            record,
            inodes,
            seen,
        })
    }

    fn find(&self, filesystem: u32, inode: u64) -> Option<usize> {
        let number = |(filesystem, inode): &(u32, &MemoryInode)| (*filesystem, inode.inode);
        let wanted = (filesystem, inode);
        self.inodes.binary_search_by_key(&wanted, number).ok()
    }

    fn filesystem(&self, number: u32) -> Option<&'a MemoryFilesystem> {
        super::find(&self.record.memory_filesystems, |at| at.number, number)
    }

    fn is_directory(&self, at: usize) -> bool {
        matches!(self.inodes[at].1.node, MemoryNode::Directory(_))
    }

    fn check_inodes(&self) -> Checked {
        let number = |at: &(u32, &MemoryInode)| (at.0, at.1.inode);
        if !self
            .inodes
            .is_sorted_by(|one, next| number(one) < number(next))
        {
            return Err("inodes out of order");
        }
        for filesystem in &self.record.memory_filesystems {
            let root = self.find(filesystem.number, filesystem.root);
            let root = root.filter(|root| self.is_directory(*root));
            root.ok_or("no root directory")?;
        }
        for (filesystem, inode) in &self.inodes {
            let filesystem = self.filesystem(*filesystem).ok_or(NO_FILESYSTEM)?;
            if !(1..filesystem.next_inode).contains(&inode.inode) {
                return Err("a number that is still free");
            }
            if inode.mode & !0o7777 != 0 {
                return Err("no such permissions");
            }
            if inode.flags & !FLAGS != 0 {
                return Err("no such flags");
            }
            if matches!(&inode.node, MemoryNode::File(file) if file.seals & !SEALS != 0) {
                return Err("no such seals");
            }
            if inode.is_linkable && (inode.links, self.is_file(inode)) != (0, true) {
                return Err("a name to come for what has one");
            }
            let times = [
                &inode.born,
                &inode.accessed,
                &inode.modified,
                &inode.changed,
            ];
            if !times.into_iter().all(is_time) {
                return Err("a time past its second");
            }
            if inode.above != 0 {
                let above = self.find(filesystem.number, inode.above);
                let above = above.filter(|above| self.is_directory(*above));
                above.ok_or(NO_DIRECTORY)?;
            }
        }
        Ok(())
    }

    fn is_file(&self, inode: &MemoryInode) -> bool {
        matches!(inode.node, MemoryNode::File(_))
    }

    /// An object is one file's.
    fn check_objects(&self) -> Result<(), Why> {
        let objects = self.inodes.iter().filter_map(|(_, inode)| {
            let MemoryNode::File(file) = &inode.node else {
                return None;
            };
            (file.object != 0).then_some(file.object)
        });
        let mut all = list_of(objects.clone().count())?;
        for number in objects {
            let object = super::find(&self.record.objects, |at| at.number, number);
            match object.ok_or(Why::Value(NO_OBJECT))?.contents {
                Contents::Memory(_) => {}
                Contents::File(_)
                | Contents::Vdso(_)
                | Contents::VdsoInTime(_)
                | Contents::Ring
                | Contents::Pool(_) => {
                    return Err(Why::Value("an object that is no file in memory"))
                }
            }
            all.push(number);
        }
        sort_by_key(&mut all, |number| *number);
        match all.is_sorted_by(|one, next| one < next) {
            true => Ok(()),
            false => Err(Why::Value("two files with one object")),
        }
    }

    fn names(&self) -> impl Iterator<Item = (u32, &'a MemoryName)> {
        let sections = self.record.memory_names.iter();
        sections.flat_map(|section| section.names.iter().map(|at| (section.filesystem, at)))
    }

    fn check_names(&mut self) -> Checked {
        let place =
            |(filesystem, name): (u32, &MemoryName)| (filesystem, name.directory, name.cookie);
        if !self.names().map(place).is_sorted_by(|one, next| one < next) {
            return Err("names out of order");
        }
        for (filesystem, name) in self.names() {
            let text = &name.name.0[..];
            let is_none = matches!(text, b"" | b"." | b"..") || text.len() > LONGEST_NAME;
            if is_none || text.iter().any(|byte| matches!(byte, b'/' | 0)) {
                return Err("no name of a file");
            }
            let directory = self.find(filesystem, name.directory).ok_or(NO_DIRECTORY)?;
            let MemoryNode::Directory(next) = self.inodes[directory].1.node else {
                return Err(NO_DIRECTORY);
            };
            if name.cookie >= next {
                return Err("a cookie that is still free");
            }
            let named = self.find(filesystem, name.inode).ok_or("no such inode")?;
            self.seen[directory].entries += 1;
            self.seen[named].names += 1;
            if self.is_directory(named) {
                self.seen[directory].directories += 1;
                if self.inodes[named].1.above != name.directory {
                    return Err("a directory with another one above");
                }
            }
        }
        Ok(())
    }

    /// A name is in its directory once.
    fn check_doubles(&self) -> Result<(), Why> {
        let mut all = list_of(self.names().count())?;
        all.extend(
            self.names()
                .map(|(filesystem, name)| (filesystem, name.directory, &name.name.0[..])),
        );
        // The names of a directory are next to each other already.
        for names in all.chunk_by_mut(|one, next| (one.0, one.1) == (next.0, next.1)) {
            sort_by_key(names, |(_, _, name)| *name);
        }
        match all.is_sorted_by(|one, next| one < next) {
            true => Ok(()),
            false => Err(Why::Value("a name that is there twice")),
        }
    }

    fn check_links(&mut self) -> Checked {
        for at in 0..self.inodes.len() {
            let (filesystem, inode) = self.inodes[at];
            let Seen {
                names,
                entries,
                directories,
                ..
            } = self.seen[at];
            let is_root = self.is_root(at);
            let links = match (self.is_directory(at), is_root, names) {
                (false, _, names) => names,
                (true, false, 0) if entries != 0 => return Err("names in a removed directory"),
                (true, false, 0) => 0,
                (true, false, 1) | (true, true, 0) => 2 + directories,
                (true, ..) => return Err("a directory with two names"),
            };
            if inode.links != links {
                return Err("not as many links as names");
            }
            if is_root && inode.above != inode.inode {
                return Err("a root below another directory");
            }
            if self.is_directory(at) && names != 0 {
                self.go_up(filesystem, at)?;
            }
        }
        Ok(())
    }

    fn is_root(&self, at: usize) -> bool {
        let (filesystem, inode) = self.inodes[at];
        let filesystem = self.filesystem(filesystem);
        filesystem.is_some_and(|filesystem| filesystem.root == inode.inode)
    }

    /// Finds the root above the directory `start`. Each directory that has a
    /// name is in the one above it.
    fn go_up(&mut self, filesystem: u32, start: usize) -> Checked {
        let mut at = start;
        while !self.is_root(at) {
            match self.seen[at].way {
                Way::Unknown => self.seen[at].way = Way::Searched,
                Way::Searched => return Err("a directory below itself"),
                Way::Ends => break,
            }
            let above = self.inodes[at].1.above;
            at = self.find(filesystem, above).ok_or(NO_DIRECTORY)?;
        }
        let mut at = start;
        while self.seen[at].way == Way::Searched {
            self.seen[at].way = Way::Ends;
            let above = self.inodes[at].1.above;
            at = self.find(filesystem, above).ok_or(NO_DIRECTORY)?;
        }
        Ok(())
    }

    fn check_attributes(&self) -> Checked {
        let sections = self.record.memory_attributes.iter();
        let all = sections
            .flat_map(|section| section.attributes.iter().map(|at| (section.filesystem, at)));
        let place =
            |(filesystem, at): (u32, &'a MemoryAttribute)| (filesystem, at.inode, &at.name.0[..]);
        if !all.clone().map(place).is_sorted_by(|one, next| one < next) {
            return Err("attributes out of order");
        }
        for (filesystem, at) in all {
            self.find(filesystem, at.inode).ok_or("no such inode")?;
            if at.name.0.is_empty() || at.name.0.contains(&0) {
                return Err("no name of an attribute");
            }
        }
        Ok(())
    }
}

fn list_of<T>(count: usize) -> Result<Vec<T>, Why> {
    let mut list = Vec::new();
    list.try_reserve_exact(count).map_err(|_| Why::NoMemory)?;
    Ok(list)
}

fn is_time(time: &FileTime) -> bool {
    time.nanos < 1_000_000_000
}

/// What a file that the kernel makes itself has.
pub fn check_owned(own: &Owned) -> Checked {
    if own.mode & !0o7777 != 0 {
        return Err("no such permissions");
    }
    let times = [&own.accessed, &own.modified, &own.changed];
    match times.into_iter().all(is_time) {
        true => Ok(()),
        false => Err("a time past its second"),
    }
}

const NO_FILESYSTEM: &str = "no such filesystem";
const NO_DIRECTORY: &str = "no such directory";
