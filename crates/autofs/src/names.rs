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
