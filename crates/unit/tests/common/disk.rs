//! A disk in memory for the calls that change unit files.

use std::cell::RefCell;
use std::collections::BTreeMap;

use abi::Errno;
use unit::install::{Disk, Stat};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Node {
    File(String),
    Link(String),
    Directory,
}

/// A filesystem in memory, a part of which can take no writes.
pub struct Memory {
    pub nodes: RefCell<BTreeMap<String, Node>>,
    pub read_only: Option<&'static str>,
}

impl Memory {
    pub fn new(files: &[(&str, &str)]) -> Memory {
        let memory = Memory {
            nodes: RefCell::default(),
            read_only: None,
        };
        memory.put("/etc/systemd/system", Node::Directory);
        memory.unit("multi-user.target", "");
        for (name, text) in files {
            memory.unit(name, text);
        }
        memory
    }

    /// A unit that came with the system. Its text is never empty.
    pub fn unit(&self, name: &str, text: &str) {
        self.file(&format!("/usr/lib/systemd/system/{name}"), text);
    }

    pub fn file(&self, path: &str, text: &str) {
        self.put(path, Node::File(format!("[Unit]\n{text}")));
    }

    pub fn link_to(&self, path: &str, target: &str) {
        self.put(path, Node::Link(target.into()));
    }

    pub fn put(&self, path: &str, node: Node) {
        let mut nodes = self.nodes.borrow_mut();
        for (at, _) in path.match_indices('/').skip(1) {
            nodes.entry(path[..at].into()).or_insert(Node::Directory);
        }
        nodes.insert(path.into(), node);
    }

    fn node(&self, path: &str) -> Result<Node, Errno> {
        if path == "/" {
            return Ok(Node::Directory);
        }
        self.nodes
            .borrow()
            .get(&self.place(path)?)
            .cloned()
            .ok_or(Errno::ENOENT)
    }

    /// Follows the links in the directories of a path, as on NixOS, where
    /// the one with the unit files leads into the store.
    fn place(&self, path: &str) -> Result<String, Errno> {
        let (parent, name) = path.rsplit_once('/').ok_or(Errno::EINVAL)?;
        if parent.is_empty() {
            return Ok(path.into());
        }
        match self.node(parent)? {
            Node::Directory => Ok(format!("{}/{name}", self.place(parent)?)),
            Node::Link(target) => self.place(&format!("{target}/{name}")),
            Node::File(_) => Err(Errno::ENOTDIR),
        }
    }

    /// The place of a path that is to change.
    fn to_change(&self, path: &str) -> Result<String, Errno> {
        let path = self.place(path)?;
        match self.read_only {
            Some(dir) if path.starts_with(dir) => Err(Errno::EROFS),
            _ => Ok(path),
        }
    }

    pub fn links(&self) -> Vec<(String, String)> {
        let nodes = self.nodes.borrow();
        let links = nodes.iter().filter_map(|(path, node)| match node {
            Node::Link(target) => Some((path.clone(), target.clone())),
            _ => None,
        });
        links.collect()
    }
}

impl Disk for Memory {
    fn stat(&self, path: &str) -> Result<Stat, Errno> {
        if path == "/dev/null" {
            return Ok(Stat::Empty);
        }
        if path == "/dev" {
            return Ok(Stat::Directory);
        }
        Ok(match self.node(path)? {
            Node::File(text) if text.is_empty() => Stat::Empty,
            Node::File(_) => Stat::File,
            Node::Link(_) => Stat::Link,
            Node::Directory => Stat::Directory,
        })
    }

    fn read(&self, path: &str) -> Result<String, Errno> {
        match self.node(path)? {
            Node::File(text) => Ok(text),
            _ => Err(Errno::EINVAL),
        }
    }

    fn list(&self, path: &str) -> Result<Vec<(String, Stat)>, Errno> {
        let path = match self.node(path)? {
            Node::Directory => self.place(path)?,
            Node::Link(target) => target,
            Node::File(_) => return Err(Errno::ENOTDIR),
        };
        let prefix = format!("{path}/");
        let nodes = self.nodes.borrow();
        let names = nodes.keys().filter_map(|path| path.strip_prefix(&prefix));
        names
            .filter(|name| !name.contains('/'))
            .map(|name| Ok((name.to_string(), self.stat(&format!("{prefix}{name}"))?)))
            .collect()
    }

    fn link(&self, path: &str) -> Result<String, Errno> {
        match self.node(path)? {
            Node::Link(target) => Ok(target),
            _ => Err(Errno::EINVAL),
        }
    }

    fn make_directory(&self, path: &str) -> Result<(), Errno> {
        if self.node(path).is_ok() {
            return Err(Errno::EEXIST);
        }
        let path = self.to_change(path)?;
        self.nodes.borrow_mut().insert(path, Node::Directory);
        Ok(())
    }

    fn make_link(&self, target: &str, path: &str) -> Result<(), Errno> {
        if self.node(path).is_ok() {
            return Err(Errno::EEXIST);
        }
        self.replace_link(target, path)
    }

    fn replace_link(&self, target: &str, path: &str) -> Result<(), Errno> {
        let path = self.to_change(path)?;
        self.nodes
            .borrow_mut()
            .insert(path, Node::Link(target.into()));
        Ok(())
    }

    fn remove(&self, path: &str) -> Result<(), Errno> {
        self.node(path)?;
        let path = self.to_change(path)?;
        self.nodes.borrow_mut().remove(&path);
        Ok(())
    }

    fn remove_directory(&self, path: &str) -> Result<(), Errno> {
        if !self.list(path)?.is_empty() {
            return Err(Errno::ENOTEMPTY);
        }
        self.remove(path)
    }
}
