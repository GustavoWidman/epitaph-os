//! One generation's unit files, keyed by the names the loader opens.
//!
//! `nixos/units.py` writes [version, resolved root, directory]. An object
//! lists a directory, a string holds a file and [target, contents] keeps
//! both answers for a link. A link's contents can also be false (dangling)
//! or null (resolve on the running system).

use std::cell::{Cell, OnceCell};
use std::collections::BTreeMap;
use std::hash::{DefaultHasher, Hash, Hasher};

use super::Files;
use crate::json::{self, Value};

/// The directory at the root of a generation's snapshot.
pub struct Tree {
    resolved: String,
    root: Entry,
    stamp: u128,
}

struct Entry {
    link: Option<String>,
    contents: Contents,
}

enum Contents {
    Directory(BTreeMap<String, Entry>),
    Text(String),
    Missing,
    /// A link leaves the immutable store. Follow it on the running machine.
    Live,
}

impl Tree {
    /// Check the whole tree before serving even the first directory listing.
    pub fn parse(text: &str, resolved: &str) -> Result<Self, String> {
        let Value::Array(fields) = json::parse(text).map_err(|e| e.to_string())? else {
            return Err("invalid unit snapshot".into());
        };
        let Ok([Value::Unsigned(version), Value::String(root), Value::Object(entries)]) =
            <[_; 3]>::try_from(fields)
        else {
            return Err("invalid unit snapshot header".into());
        };
        if version != 1 {
            return Err(format!("unknown unit snapshot version {version}"));
        }
        if root != resolved {
            return Err(format!("unit snapshot is for {root}, found {resolved}"));
        }
        let mut hash = DefaultHasher::new();
        root.hash(&mut hash);
        Ok(Self {
            resolved: root,
            root: Entry::parse(Value::Object(entries)).ok_or("invalid unit snapshot entry")?,
            stamp: u128::from(hash.finish()) + 1,
        })
    }
}

impl Entry {
    fn parse(value: Value) -> Option<Self> {
        let (link, value) = match value {
            Value::Array(pair) => {
                let [Value::String(target), value] = <[_; 2]>::try_from(pair).ok()? else {
                    return None;
                };
                if target.is_empty() || target.contains('\0') {
                    return None;
                }
                (Some(target), value)
            }
            other => (None, other),
        };
        let contents = match value {
            Value::String(text) => Contents::Text(text),
            Value::Object(entries) => {
                let mut directory = BTreeMap::new();
                for (name, value) in entries {
                    if matches!(name.as_str(), "" | "." | "..")
                        || name.contains(['/', '\0'])
                        || directory.insert(name, Self::parse(value)?).is_some()
                    {
                        return None;
                    }
                }
                Contents::Directory(directory)
            }
            Value::Null if link.is_some() => Contents::Live,
            Value::Bool(false) if link.is_some() => Contents::Missing,
            _ => return None,
        };
        Some(Self { link, contents })
    }
}

/// A snapshot lasts for one search index. Other directories and links into
/// mutable directories still use the underlying filesystem.
pub struct Snapshot<F> {
    disk: F,
    directory: String,
    open: fn(&str) -> Result<Tree, String>,
    tree: OnceCell<Option<Tree>>,
    status: Cell<Option<Result<(), String>>>,
}

impl<F> Snapshot<F> {
    pub fn new(disk: F, directory: String, open: fn(&str) -> Result<Tree, String>) -> Self {
        Self {
            disk,
            directory,
            open,
            tree: OnceCell::new(),
            status: Cell::new(None),
        }
    }

    /// A single notice for the caller to log when an index was built.
    pub fn take_status(&self) -> Option<Result<(), String>> {
        self.status.take()
    }

    fn lookup(&self, path: &str) -> Lookup<'_> {
        let Some(suffix) = path.strip_prefix(&self.directory) else {
            return Lookup::Disk;
        };
        if !suffix.is_empty() && !suffix.starts_with('/') {
            return Lookup::Disk;
        }
        let tree = self
            .tree
            .get_or_init(|| match (self.open)(&self.directory) {
                Ok(tree) => {
                    self.status.set(Some(Ok(())));
                    Some(tree)
                }
                Err(error) => {
                    self.status.set(Some(Err(error)));
                    None
                }
            });
        let Some(tree) = tree else {
            return Lookup::Disk;
        };
        let mut entry = &tree.root;
        for name in suffix.split('/').filter(|s| !s.is_empty() && *s != ".") {
            if name == ".." {
                return Lookup::Disk;
            }
            match &entry.contents {
                Contents::Directory(dir) => match dir.get(name) {
                    Some(child) => entry = child,
                    None => return Lookup::Absent,
                },
                Contents::Live => return Lookup::Disk,
                _ => return Lookup::Absent,
            }
        }
        Lookup::Found(entry, tree.stamp)
    }
}

enum Lookup<'a> {
    Disk,
    Absent,
    Found(&'a Entry, u128),
}

impl<F: Files> Files for Snapshot<F> {
    fn rescan(&mut self) {
        self.tree.take();
        self.disk.rescan();
    }

    fn read(&self, path: &str) -> Option<String> {
        match self.lookup(path) {
            Lookup::Found(entry, _) => match &entry.contents {
                Contents::Text(text) => Some(text.clone()),
                Contents::Live => self.disk.read(path),
                _ => None,
            },
            Lookup::Absent => None,
            Lookup::Disk => self.disk.read(path),
        }
    }

    fn read_program(&self, path: &str) -> Option<String> {
        // Programs live beside their fragments in the immutable directory.
        // Their directives use the store spelling rather than the /etc link.
        if let Some(Some(tree)) = self.tree.get() {
            if let Some(rest) = path
                .strip_prefix(&tree.resolved)
                .filter(|p| p.starts_with('/'))
            {
                if let Lookup::Found(entry, _) = self.lookup(&format!("{}{rest}", self.directory)) {
                    if let Contents::Text(data) = &entry.contents {
                        return Some(data.clone());
                    }
                }
            }
        }
        self.disk.read_program(path)
    }

    fn list(&self, path: &str) -> Vec<String> {
        match self.lookup(path) {
            Lookup::Found(entry, _) => match &entry.contents {
                Contents::Directory(dir) => dir.keys().cloned().collect(),
                Contents::Live => self.disk.list(path),
                _ => Vec::new(),
            },
            Lookup::Absent => Vec::new(),
            Lookup::Disk => self.disk.list(path),
        }
    }

    fn link(&self, path: &str) -> Option<String> {
        match self.lookup(path) {
            Lookup::Found(entry, _) => entry.link.clone(),
            Lookup::Absent => None,
            Lookup::Disk => self.disk.link(path),
        }
    }

    fn stamp(&self, path: &str) -> u128 {
        match self.lookup(path) {
            Lookup::Found(entry, stamp) => match entry.contents {
                Contents::Live => self.disk.stamp(path),
                _ => stamp,
            },
            Lookup::Absent => 0,
            Lookup::Disk => self.disk.stamp(path),
        }
    }
}
