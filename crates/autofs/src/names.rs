//! The names in an autofs. Its daemon makes and removes them: a directory to
//! mount something on, and those on the way there, or a symlink instead of a
//! mount.

use alloc::{collections::BTreeMap, vec::Vec};

use abi::Errno;

/// A file, as the tree of names knows it.
pub trait Node: Clone {
    /// Tells it from every other in the autofs.
    fn number(&self) -> u64;
    fn is_directory(&self) -> bool;
}

/// A name, and where it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Named<'a, N> {
    pub directory: u64,
    pub place: u64,
    pub name: &'a [u8],
    pub node: &'a N,
}

/// All of them, by the numbers of the directories they are in.
pub struct Names<N> {
    directories: BTreeMap<u64, Directory<N>>,
}

struct Directory<N> {
    /// Where in `entries` each name is.
    places: BTreeMap<Vec<u8>, u64>,
    /// In the order they came. No place is used twice, so that a listing
    /// goes on where it was whatever comes and goes meanwhile.
    entries: BTreeMap<u64, (Vec<u8>, N)>,
    next: u64,
    /// How many of them are directories.
    directories: usize,
}

impl<N> Default for Directory<N> {
    fn default() -> Self {
        Directory {
            places: BTreeMap::new(),
            entries: BTreeMap::new(),
            next: 0,
            directories: 0,
        }
    }
}

/// Those of an autofs that is gone, to which none is added.
impl<N> Default for Names<N> {
    fn default() -> Self {
        Names {
            directories: BTreeMap::new(),
        }
    }
}

impl<N: Node> Names<N> {
    /// Those of a new autofs, whose root is the directory `root`.
    pub fn new(root: u64) -> Names<N> {
        Names {
            directories: BTreeMap::from([(root, Directory::default())]),
        }
    }

    /// What `name` is in `directory`.
    pub fn find(&self, directory: u64, name: &[u8]) -> Option<&N> {
        let directory = self.directories.get(&directory)?;
        let place = directory.places.get(name)?;
        Some(&directory.entries[place].1)
    }

    /// What is at `path` below `directory`, each name after a slash but the
    /// first.
    pub fn find_at(&self, directory: u64, path: &[u8]) -> Option<&N> {
        let mut names = path.split(|&byte| byte == b'/');
        let first = self.find(directory, names.next()?)?;
        names.try_fold(first, |at, name| self.find(at.number(), name))
    }

    /// Whether nothing is in `directory`, which may be gone.
    pub fn is_empty(&self, directory: u64) -> bool {
        let directory = self.directories.get(&directory);
        directory.is_none_or(|directory| directory.entries.is_empty())
    }

    /// How many directories are in `directory`.
    pub fn directories_in(&self, directory: u64) -> usize {
        let directory = self.directories.get(&directory);
        directory.map_or(0, |directory| directory.directories)
    }

    /// Calls `node` `name` in `directory`. `ENOENT` if that is gone, and
    /// `EEXIST` if the name is taken.
    pub fn add(&mut self, directory: u64, name: &[u8], node: N) -> Result<(), Errno> {
        let within = self.directories.get_mut(&directory).ok_or(Errno::ENOENT)?;
        if within.places.contains_key(name) {
            return Err(Errno::EEXIST);
        }
        let place = within.next;
        within.next += 1;
        within.directories += usize::from(node.is_directory());
        within.places.insert(name.to_vec(), place);
        let (number, is_directory) = (node.number(), node.is_directory());
        within.entries.insert(place, (name.to_vec(), node));
        if is_directory {
            self.directories.insert(number, Directory::default());
        }
        Ok(())
    }

    /// Removes `name`, a directory if `is_directory`, from `directory`.
    /// `ENOTEMPTY` for a directory with something in it.
    pub fn remove(&mut self, directory: u64, name: &[u8], is_directory: bool) -> Result<N, Errno> {
        let node = self.find(directory, name).ok_or(Errno::ENOENT)?;
        let number = node.number();
        match (node.is_directory(), is_directory) {
            (true, false) => return Err(Errno::EISDIR),
            (false, true) => return Err(Errno::ENOTDIR),
            (true, true) if !self.is_empty(number) => return Err(Errno::ENOTEMPTY),
            _ => {}
        }
        self.directories.remove(&number);
        let within = self.directories.get_mut(&directory).ok_or(Errno::ENOENT)?;
        within.directories -= usize::from(is_directory);
        let place = within.places.remove(name).ok_or(Errno::ENOENT)?;
        let (_, node) = within.entries.remove(&place).ok_or(Errno::ENOENT)?;
        Ok(node)
    }

    /// The name that comes after the one at `last`, a directory and a place in
    /// it, or the first. They are in the order of those two numbers.
    pub fn after(&self, last: Option<(u64, u64)>) -> Option<Named<'_, N>> {
        let from = last.map_or(0, |(directory, _)| directory);
        let mut directories = self.directories.range(from..);
        directories.find_map(|(&directory, within)| {
            let last = last.filter(|&(own, _)| own == directory);
            let from = last.map_or(0, |(_, place)| place + 1);
            let (&place, (name, node)) = within.entries.range(from..).next()?;
            Some(Named {
                directory,
                place,
                name,
                node,
            })
        })
    }

    /// The place that the next name in `directory` gets, which may be gone.
    pub fn next_place(&self, directory: u64) -> u64 {
        let directory = self.directories.get(&directory);
        directory.map_or(0, |directory| directory.next)
    }

    /// Those of an autofs whose root is the directory `root`, where the next
    /// name gets the place `next`. What was in there is yet to
    /// [come](Names::put).
    pub fn arrived(root: u64, next: u64) -> Names<N> {
        let mut names = Names::new(root);
        names.set_next(root, next);
        names
    }

    /// Puts something back where it was, after the directory it is in. If it is
    /// a directory itself, the next name in it gets the place `next`. `EEXIST`
    /// if the name or the place is taken.
    pub fn put(&mut self, named: Named<'_, N>, next: u64) -> Result<(), Errno> {
        let Named {
            directory,
            place,
            name,
            node,
        } = named;
        let within = self.directories.get(&directory).ok_or(Errno::ENOENT)?;
        if within.entries.contains_key(&place) {
            return Err(Errno::EEXIST);
        }
        let after = within.next;
        self.set_next(directory, place);
        let added = self.add(directory, name, node.clone());
        self.set_next(directory, after);
        added?;
        if node.is_directory() {
            self.set_next(node.number(), next);
        }
        Ok(())
    }

    fn set_next(&mut self, directory: u64, next: u64) {
        if let Some(directory) = self.directories.get_mut(&directory) {
            directory.next = next;
        }
    }

    /// At most `most` of what is in `directory` from `place` on, each with
    /// the place after it.
    pub fn list(&self, directory: u64, place: u64, most: usize) -> Vec<(u64, Vec<u8>, N)> {
        let directory = self.directories.get(&directory);
        let entries = directory
            .into_iter()
            .flat_map(|it| it.entries.range(place..));
        let entries = entries.map(|(at, (name, node))| (at + 1, name.clone(), node.clone()));
        entries.take(most).collect()
    }
}
