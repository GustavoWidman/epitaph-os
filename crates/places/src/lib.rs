//! Things that each have a path in one tree, such as the devices in sysfs:
//! found by it, and listed by directory.

#![no_std]

extern crate alloc;

use alloc::{sync::Arc, vec::Vec};
use core::{cmp::Ordering, ops::Deref};

pub trait Placed {
    /// Names with a slash between each two, and without a zero byte.
    fn path(&self) -> &str;
}

impl<T: Placed> Placed for Arc<T> {
    fn path(&self) -> &str {
        T::path(self)
    }
}

/// What there is at a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum At<'a, T> {
    Thing(&'a T),
    /// A directory on the way to a thing.
    Way,
    Nothing,
}

/// The things in the order they came, which it dereferences to.
#[derive(Clone, Debug)]
pub struct Places<T> {
    things: Vec<T>,
    /// Where each is in `things`, by its path and then by when it came. The
    /// paths are compared name by name, so that what is below a directory
    /// follows it.
    order: Vec<usize>,
}

impl<T> Default for Places<T> {
    fn default() -> Self {
        Places {
            things: Vec::new(),
            order: Vec::new(),
        }
    }
}

impl<T> Deref for Places<T> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        &self.things
    }
}

/// The order of two paths name by name, which is that of their bytes if a
/// slash comes before what a name can have.
fn compare(a: &str, b: &str) -> Ordering {
    let place = |byte| if byte == b'/' { 0 } else { byte };
    a.bytes().map(place).cmp(b.bytes().map(place))
}

/// The rest of `path` from the directory `at`, which is empty for the root.
fn below<'a>(at: &str, path: &'a str) -> Option<&'a str> {
    match at {
        "" => Some(path),
        _ => path.strip_prefix(at)?.strip_prefix('/'),
    }
}

impl<T: Placed> Places<T> {
    /// Adds `thing` as the last. Several may have one path, at which the
    /// first of them is found.
    pub fn push(&mut self, thing: T) {
        let place = self.after(thing.path());
        self.order.insert(place, self.things.len());
        self.things.push(thing);
    }

    /// Lets go of the things that `keep` is false for.
    pub fn retain(&mut self, keep: impl Fn(&T) -> bool) {
        let mut kept = 0;
        let numbers: Vec<Option<usize>> = (self.things.iter())
            .map(|thing| {
                let number = keep(thing).then_some(kept);
                kept += usize::from(number.is_some());
                number
            })
            .collect();
        self.order = (self.order.iter())
            .filter_map(|&number| numbers[number])
            .collect();
        let mut number = numbers.iter();
        self.things
            .retain(|_| number.next().is_some_and(Option::is_some));
    }

    pub fn at(&self, path: &str) -> At<'_, T> {
        let from = |&number: &usize| compare(self.things[number].path(), path).is_lt();
        let Some(&next) = self.order.get(self.order.partition_point(from)) else {
            return At::Nothing;
        };
        let thing = &self.things[next];
        if thing.path() == path {
            At::Thing(thing)
        } else if below(path, thing.path()).is_some() {
            At::Way
        } else {
            At::Nothing
        }
    }

    /// Each name in the directory `at`, with the thing that is there unless
    /// it is on the way to one.
    pub fn list<'a>(&'a self, at: &'a str) -> impl Iterator<Item = (&'a str, Option<&'a T>)> {
        let mut next = match at {
            "" => 0,
            _ => self.after(at),
        };
        core::iter::from_fn(move || {
            let thing = &self.things[*self.order.get(next)?];
            let rest = below(at, thing.path())?;
            let name = rest.split('/').next()?;
            let path = &thing.path()[..thing.path().len() - rest.len() + name.len()];
            // The first of this directory is the thing itself, if there is one.
            let is_below = |&number: &usize| {
                let other = self.things[number].path();
                other == path || below(path, other).is_some()
            };
            next += self.order[next..].partition_point(is_below);
            Some((name, (rest == name).then_some(thing)))
        })
    }

    /// The place in `order` behind every thing at `path` or before it.
    fn after(&self, path: &str) -> usize {
        (self.order).partition_point(|&number| compare(self.things[number].path(), path).is_le())
    }
}
