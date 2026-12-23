//! What the tests share: units in memory, and a system that runs them.
#![allow(dead_code)]

pub mod disk;
pub mod world;

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::rc::Rc;

use unit::config::Unit;
use unit::load::{Files, Loader};
use unit::name::Name;
use unit::specifier::Host;

#[derive(Clone, Default)]
pub struct Tree(Rc<RefCell<BTreeMap<String, Node>>>);

enum Node {
    File(String),
    Link(String),
}

impl Tree {
    /// Units in `/etc/systemd/system`, each `(name, text)`.
    pub fn units(units: &[(&str, &str)]) -> Tree {
        let tree = Tree::default();
        for (name, text) in units {
            tree.unit(name, text);
        }
        tree
    }

    pub fn unit(&self, name: &str, text: &str) {
        self.file(&format!("/etc/systemd/system/{name}"), text);
    }

    pub fn file(&self, path: &str, text: &str) {
        let node = Node::File(text.to_string());
        self.0.borrow_mut().insert(path.to_string(), node);
    }

    pub fn link(&self, path: &str, target: &str) {
        let node = Node::Link(target.to_string());
        self.0.borrow_mut().insert(path.to_string(), node);
    }

    pub fn remove(&self, path: &str) {
        self.0.borrow_mut().remove(path);
    }

    pub fn loader(&self) -> Loader<Tree> {
        let paths = unit::load::SEARCH_PATH.map(str::to_string).to_vec();
        Loader::new(self.clone(), host(), paths)
    }

    pub fn load(&self, name: &str) -> Unit {
        self.loader().load(&Name::new(name))
    }
}

impl Files for Tree {
    fn read(&self, path: &str) -> Option<String> {
        if path == "/dev/null" {
            return Some(String::new());
        }
        let target = match self.0.borrow().get(path)? {
            Node::File(text) => return Some(text.clone()),
            Node::Link(target) if target.starts_with('/') => target.clone(),
            Node::Link(target) => {
                let parent = path.rsplit_once('/').map_or("", |(parent, _)| parent);
                unit::name::normalize_path(&format!("{parent}/{target}"))?
            }
        };
        self.read(&target)
    }

    fn list(&self, path: &str) -> Vec<String> {
        let prefix = format!("{path}/");
        let mut names: Vec<String> = self
            .0
            .borrow()
            .keys()
            .filter_map(|path| path.strip_prefix(&prefix))
            .map(|rest| rest.split('/').next().unwrap_or(rest).to_string())
            .collect();
        names.dedup();
        names
    }

    fn link(&self, path: &str) -> Option<String> {
        match self.0.borrow().get(path)? {
            Node::Link(target) => Some(target.clone()),
            Node::File(_) => None,
        }
    }

    fn stamp(&self, path: &str) -> u128 {
        let mut hasher = DefaultHasher::new();
        self.list(path).hash(&mut hasher);
        self.read(path).hash(&mut hasher);
        hasher.finish().into()
    }
}

pub fn host() -> Host {
    Host {
        architecture: "x86-64".to_string(),
        boot_id: "0123456789abcdef0123456789abcdef".to_string(),
        machine_id: "fedcba9876543210fedcba9876543210".to_string(),
        hostname: "box.example.org".to_string(),
        pretty_hostname: "A Box".to_string(),
        kernel_release: "6.1.0".to_string(),
        memory: 8 << 30,
        tasks: 32768,
        os_release: [
            ("ID", "nixos"),
            ("VERSION_ID", "26.05"),
            ("BUILD_ID", "26.05.1"),
            ("VARIANT_ID", "server"),
            ("IMAGE_ID", "img"),
            ("IMAGE_VERSION", "33"),
        ]
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .to_vec(),
        coredump_filter: 0x23,
        ..Host::default()
    }
}
