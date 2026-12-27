//! The numbers of a pid namespace.
//!
//! The kernel knows a process, a thread, a process group and a session by
//! the id they have in the initial pid namespace. Each further namespace
//! that can see one gives it a number of its own, and a [`Numbers`] is the
//! table of one such namespace: it finds the number of an id and the id
//! behind a number.
//!
//! An id keeps its number for as long as somebody holds it: the process or
//! the thread itself, and every process whose group or session it names.

#![no_std]

extern crate alloc;

mod window;

use alloc::collections::BTreeMap;

use abi::Errno;

pub use window::Window;

/// An id in the initial namespace, or a number in another.
pub type Pid = i32;

/// The number of the process that takes the orphans of a namespace, and
/// with which the namespace ends.
pub const REAPER: Pid = 1;

/// Every number is below it.
pub const MAX: Pid = 1 << 22;

/// Where numbers start over past the highest, which leaves the low ones to
/// the programs that started first.
pub const FIRST_REUSED: Pid = 300;

/// The table of one namespace.
#[derive(Debug)]
pub struct Numbers {
    names: BTreeMap<Pid, Name>,
    ids: BTreeMap<Pid, Pid>,
    next: Pid,
    /// Whether the first process has come to be.
    started: bool,
    closed: bool,
}

/// What a table has besides its numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct State {
    /// From where it looks for a free number.
    pub next: Pid,
    /// Whether the first process has come to be.
    pub started: bool,
    pub closed: bool,
}

/// What the namespace calls an id, and how many hold that.
#[derive(Debug)]
struct Name {
    number: Pid,
    holds: usize,
}

impl Default for Numbers {
    fn default() -> Self {
        Self::new()
    }
}

impl Numbers {
    pub const fn new() -> Numbers {
        Numbers {
            names: BTreeMap::new(),
            ids: BTreeMap::new(),
            next: REAPER,
            started: false,
            closed: false,
        }
    }

    /// The table that had this `state` and these ids with their numbers. Nobody
    /// holds one yet. None if there is an id or a number twice.
    pub fn of(state: State, all: impl IntoIterator<Item = [Pid; 2]>) -> Option<Numbers> {
        let State {
            next,
            started,
            closed,
        } = state;
        let mut numbers = Numbers {
            names: BTreeMap::new(),
            ids: BTreeMap::new(),
            next,
            started,
            closed,
        };
        for [id, number] in all {
            let name = Name { number, holds: 0 };
            let is_new = numbers.names.insert(id, name).is_none();
            if !is_new || numbers.ids.insert(number, id).is_some() {
                return None;
            }
        }
        Some(numbers)
    }

    pub fn state(&self) -> State {
        State {
            next: self.next,
            started: self.started,
            closed: self.closed,
        }
    }

    /// Each id with its number, in the order of the ids.
    pub fn all(&self) -> impl Iterator<Item = [Pid; 2]> + '_ {
        let names = self.names.iter();
        names.map(|(&id, name)| [id, name.number])
    }

    /// Whether each number is held as often as its id is in `held`, which is in
    /// order, and at least once. Ids without a number may be in there.
    pub fn are_held_by(&self, held: &[Pid]) -> bool {
        self.names.iter().all(|(id, name)| {
            let from = held.partition_point(|other| other < id);
            let to = held.partition_point(|other| other <= id);
            name.holds != 0 && name.holds == to - from
        })
    }

    /// Gives `id`, which has none, a number and holds it once: `wanted`, or
    /// the next free one. `ENOMEM` when the namespace is closed, `EAGAIN`
    /// without a free number, and `EINVAL` for any but the first before that
    /// has come to be. For a number asked for, also `EINVAL` if there is no
    /// such, and `EEXIST` if it is in use.
    pub fn enter(&mut self, id: Pid, wanted: Option<Pid>) -> Result<Pid, Errno> {
        if let Some(wanted) = wanted {
            if !(1..MAX).contains(&wanted) || !self.started && wanted != REAPER {
                return Err(Errno::EINVAL);
            }
            if self.ids.contains_key(&wanted) {
                return Err(Errno::EEXIST);
            }
        }
        if self.closed {
            return Err(Errno::ENOMEM);
        }
        let number = match wanted {
            Some(wanted) => wanted,
            None => self.free()?,
        };
        if !self.started && number != REAPER {
            return Err(Errno::EINVAL);
        }
        if number == self.next {
            self.next += 1;
        }
        self.names.insert(id, Name { number, holds: 1 });
        self.ids.insert(number, id);
        Ok(number)
    }

    /// The first free number from `next` on, which becomes `next`.
    fn free(&mut self) -> Result<Pid, Errno> {
        let from = |start: Pid| {
            let mut free = start;
            for &used in self.ids.range(start..).map(|(number, _)| number) {
                if used != free {
                    break;
                }
                free += 1;
            }
            (free < MAX).then_some(free)
        };
        self.next = from(self.next)
            .or_else(|| from(FIRST_REUSED))
            .ok_or(Errno::EAGAIN)?;
        Ok(self.next)
    }

    /// The first process has come to be, and others may follow.
    pub fn start(&mut self) {
        self.started = true;
    }

    /// Holds the number of `id`, if it has one.
    pub fn hold(&mut self, id: Pid) {
        if let Some(name) = self.names.get_mut(&id) {
            name.holds += 1;
        }
    }

    /// Takes one hold off the number of `id`, if it has one. Without any
    /// the number is free, and a namespace whose first process never came
    /// to be starts over.
    pub fn let_go(&mut self, id: Pid) {
        let Some(name) = self.names.get_mut(&id) else {
            return;
        };
        name.holds -= 1;
        if name.holds == 0 {
            self.ids.remove(&name.number);
            self.names.remove(&id);
            if self.names.is_empty() {
                self.next = REAPER;
            }
        }
    }

    pub fn number(&self, id: Pid) -> Option<Pid> {
        self.names.get(&id).map(|name| name.number)
    }

    pub fn id(&self, number: Pid) -> Option<Pid> {
        self.ids.get(&number).copied()
    }

    /// Every id with a number.
    pub fn ids(&self) -> impl Iterator<Item = Pid> + '_ {
        self.names.keys().copied()
    }

    /// The number given out last; 0 before the first.
    pub fn last(&self) -> Pid {
        self.next - 1
    }

    /// Has the next one get the first free number after `last`.
    pub fn set_last(&mut self, last: Pid) {
        self.next = last + 1;
    }

    /// Gives out no more numbers.
    pub fn close(&mut self) {
        self.closed = true;
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }
}

#[cfg(test)]
mod tests;
