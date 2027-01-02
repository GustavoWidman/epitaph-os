//! A tree of files that exist in name only.

#![allow(dead_code)]

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use landlock::{Anchor, Domain, Fs, Handled, Object, Pin, Ruleset};

pub const READ: Fs = Fs::LANDLOCK_ACCESS_FS_READ_FILE;
pub const WRITE: Fs = Fs::LANDLOCK_ACCESS_FS_WRITE_FILE;
pub const EXECUTE: Fs = Fs::LANDLOCK_ACCESS_FS_EXECUTE;
pub const READ_DIR: Fs = Fs::LANDLOCK_ACCESS_FS_READ_DIR;
pub const REMOVE: Fs = Fs::LANDLOCK_ACCESS_FS_REMOVE_FILE;
pub const REMOVE_DIR: Fs = Fs::LANDLOCK_ACCESS_FS_REMOVE_DIR;
pub const MAKE: Fs = Fs::LANDLOCK_ACCESS_FS_MAKE_REG;
pub const MAKE_DIR: Fs = Fs::LANDLOCK_ACCESS_FS_MAKE_DIR;
pub const REFER: Fs = Fs::LANDLOCK_ACCESS_FS_REFER;

/// A file that is always there.
pub struct Standing;

impl Anchor for Standing {
    fn stands(&self) -> bool {
        true
    }
}

pub fn pin() -> Pin {
    Arc::new(Standing)
}

/// Who does not ask what rules cost.
pub fn free(_page: *const u8) {}

pub fn object(path: &str) -> Object {
    let mut hasher = DefaultHasher::new();
    path.hash(&mut hasher);
    Object(hasher.finish(), 0)
}

/// The directory `path` is in, or nothing for the root.
pub fn parent(path: &str) -> Option<&str> {
    match path.rfind('/')? {
        _ if path == "/" => None,
        0 => Some("/"),
        at => Some(&path[..at]),
    }
}

/// `path` and the directories it is in, up to `root`.
pub fn up<'a>(path: &'a str, root: &'a str) -> impl Iterator<Item = Object> + 'a {
    let mut at = Some(path);
    std::iter::from_fn(move || {
        let here = at?;
        at = if here == root { None } else { parent(here) };
        Some(object(here))
    })
}

/// A ruleset that handles `handled` and has a rule for each of `rules`. A
/// name that ends in `.f` is a file.
pub fn ruleset(handled: Fs, rules: &[(&str, Fs)]) -> Ruleset {
    let handled = Handled {
        fs: handled,
        ..Handled::default()
    };
    let mut ruleset = Ruleset::new(handled, free).unwrap();
    for &(path, rights) in rules {
        let is_dir = !path.ends_with(".f");
        ruleset
            .allow_beneath(object(path), is_dir, pin(), rights)
            .unwrap();
    }
    ruleset
}

/// A domain of those layers, the outermost first.
pub fn domain(layers: &[Ruleset]) -> Domain {
    let mut domain = None;
    for layer in layers {
        domain = Some(Domain::enter(domain.as_ref(), layer).unwrap());
    }
    domain.unwrap()
}
