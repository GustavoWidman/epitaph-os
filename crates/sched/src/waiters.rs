//! Tasks that wait in line, each for one thing at a time. The line goes
//! through the tasks themselves, so that a wait takes no memory.

use alloc::sync::Arc;
use core::{
    mem,
    sync::atomic::{AtomicUsize, Ordering},
};

use lock::{Mutex, MutexGuard};

/// What a task has for the line it is in. Only who has that line to itself
/// changes it.
pub struct Link<T> {
    /// What the task waits for, or [`NOTHING`] in no line.
    key: AtomicUsize,
    beside: Mutex<Beside<T>>,
}

const NOTHING: usize = 0;

struct Beside<T> {
    before: Option<Arc<T>>,
    behind: Option<Arc<T>>,
}

impl<T> Link<T> {
    pub const fn new() -> Link<T> {
        Link {
            key: AtomicUsize::new(NOTHING),
            beside: Mutex::new(Beside {
                before: None,
                behind: None,
            }),
        }
    }

    /// Whether the task is in a line. It may ask without the line's lock:
    /// once it is out, whoever took it out is done with the link.
    pub fn is_in_line(&self) -> bool {
        self.key.load(Ordering::Acquire) != NOTHING
    }

    /// What the task waits for, if it is in a line.
    pub fn key(&self) -> Option<usize> {
        let key = self.key.load(Ordering::Acquire);
        (key != NOTHING).then_some(key)
    }

    /// Nobody else can have it, as the line is the caller's.
    fn beside(&self) -> MutexGuard<'_, Beside<T>> {
        let beside = self.beside.try_lock();
        beside.expect("two change a line of waiters at once")
    }
}

impl<T> Default for Link<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// A task that can wait in line.
pub trait Waiter: Sized {
    fn link(&self) -> &Link<Self>;
}

/// A line of tasks in the order they came. They may wait for different
/// things, each known by a number that is not 0.
pub struct Waiters<T> {
    first: Option<Arc<T>>,
    last: Option<Arc<T>>,
}

/// A task that left its line. The line's lock is to be let go before this is
/// dropped, as it may have the last reference to a task.
#[must_use]
pub struct Left<T> {
    pub waiter: Arc<T>,
    _others: [Option<Arc<T>>; 3],
}

impl<T: Waiter> Waiters<T> {
    pub const fn new() -> Waiters<T> {
        Waiters {
            first: None,
            last: None,
        }
    }

    /// Puts `waiter`, which is in no line, at the end.
    pub fn push(&mut self, waiter: Arc<T>, key: usize) {
        let link = waiter.link();
        assert!(key != NOTHING && !link.is_in_line());
        link.key.store(key, Ordering::Relaxed);
        let before = self.last.replace(waiter.clone());
        match &before {
            Some(before) => before.link().beside().behind = Some(waiter.clone()),
            None => self.first = Some(waiter.clone()),
        }
        link.beside().before = before;
    }

    /// Takes out the first, whatever it waits for.
    pub fn pop(&mut self) -> Option<Left<T>> {
        let first = self.first.take()?;
        let behind = first.link().beside().behind.take();
        let from_behind = match &behind {
            Some(behind) => behind.link().beside().before.take(),
            None => self.last.take(),
        };
        self.first = behind;
        first.link().key.store(NOTHING, Ordering::Release);
        Some(Left {
            waiter: first,
            _others: [from_behind, None, None],
        })
    }

    /// Takes out the first that waits for `key`.
    pub fn take_first(&mut self, key: usize) -> Option<Left<T>> {
        let mut next = self.first.clone();
        while let Some(waiter) = next {
            if waiter.link().key.load(Ordering::Relaxed) == key {
                return self.remove(&waiter);
            }
            next = waiter.link().beside().behind.clone();
        }
        None
    }

    /// Takes out `waiter`, unless somebody else did. It is in no other line.
    pub fn remove(&mut self, waiter: &T) -> Option<Left<T>> {
        let link = waiter.link();
        if !link.is_in_line() {
            return None;
        }
        let (before, behind) = {
            let mut beside = link.beside();
            (beside.before.take(), beside.behind.take())
        };
        let from_before = match &before {
            Some(before) => mem::replace(&mut before.link().beside().behind, behind.clone()),
            None => mem::replace(&mut self.first, behind.clone()),
        };
        let from_behind = match &behind {
            Some(behind) => mem::replace(&mut behind.link().beside().before, before.clone()),
            None => mem::replace(&mut self.last, before.clone()),
        };
        // The last step, as it may wait in another line from here on.
        link.key.store(NOTHING, Ordering::Release);
        Some(Left {
            waiter: from_before.expect("a waiter that its line does not lead to"),
            _others: [from_behind, before, behind],
        })
    }
}

impl<T: Waiter> Default for Waiters<T> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;

    struct Task {
        number: usize,
        link: Link<Task>,
    }

    impl Waiter for Task {
        fn link(&self) -> &Link<Task> {
            &self.link
        }
    }

    fn tasks(count: usize) -> Vec<Arc<Task>> {
        let task = |number| {
            let link = Link::new();
            Arc::new(Task { number, link })
        };
        (0..count).map(task).collect()
    }

    fn number_of(left: Option<Left<Task>>) -> Option<usize> {
        left.map(|left| left.waiter.number)
    }

    #[test]
    fn each_leaves_in_its_turn_or_on_its_own() {
        const TASKS: usize = 40;
        const KEYS: usize = 3;
        let tasks = tasks(TASKS);
        let mut line = Waiters::new();
        // The number and the key of those in line.
        let mut model: Vec<(usize, usize)> = Vec::new();
        let mut random = 1u32;
        let mut below = |limit: usize| {
            random = random.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (random >> 16) as usize % limit
        };
        for _ in 0..100_000 {
            let (number, key) = (below(TASKS), 1 + below(KEYS));
            let at = model.iter().position(|&(one, _)| one == number);
            match (below(5), at) {
                (0, _) => {
                    let first = model.iter().position(|&(_, one)| one == key);
                    let first = first.map(|at| model.remove(at).0);
                    assert_eq!(number_of(line.take_first(key)), first);
                }
                (1, _) => {
                    let left = line.remove(&tasks[number]);
                    assert_eq!(number_of(left), at.map(|at| model.remove(at).0));
                }
                (2, _) => {
                    let first = (!model.is_empty()).then(|| model.remove(0).0);
                    assert_eq!(number_of(line.pop()), first);
                }
                (_, None) => {
                    line.push(tasks[number].clone(), key);
                    model.push((number, key));
                }
                (_, Some(_)) => {}
            }
            for task in &tasks {
                let key = model.iter().find(|&&(one, _)| one == task.number);
                assert_eq!(task.link.key(), key.map(|&(_, key)| key));
                assert_eq!(task.link.is_in_line(), key.is_some());
            }
        }
        for key in 1..=KEYS {
            while line.take_first(key).is_some() {}
        }
        assert!(line.first.is_none() && line.last.is_none());
        for task in &tasks {
            assert_eq!(Arc::strong_count(task), 1, "task {}", task.number);
        }
    }

    /// The line may be all that keeps a task, which then goes with what the
    /// caller drops, not in the line.
    #[test]
    fn a_task_ends_after_it_left() {
        let mut line = Waiters::new();
        for task in tasks(3) {
            line.push(task, 1);
        }
        let left = line.take_first(1).unwrap();
        assert_eq!(left.waiter.number, 0);
        let waiter = Arc::downgrade(&left.waiter);
        drop(left);
        assert!(waiter.upgrade().is_none());
        let rest = [(); 2].map(|()| number_of(line.take_first(1)));
        assert_eq!(rest, [Some(1), Some(2)]);
    }

    #[test]
    #[should_panic]
    fn nobody_is_in_line_twice() {
        let task = tasks(1).remove(0);
        let mut line = Waiters::new();
        line.push(task.clone(), 1);
        line.push(task, 2);
    }
}
