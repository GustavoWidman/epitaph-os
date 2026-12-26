//! Tasks that wait in line, each for one thing at a time. The line goes
//! through the tasks themselves, so that a wait takes no memory.

use alloc::sync::Arc;
use core::{
    cell::UnsafeCell,
    ptr::NonNull,
    sync::atomic::{AtomicUsize, Ordering},
};

/// What a task has for the line it is in. Only who has that line to itself
/// changes it.
pub struct Link<T> {
    /// What the task waits for, or [`NOTHING`] in no line.
    key: AtomicUsize,
    node: UnsafeCell<Node<T>>,
}

// SAFETY: a node is that of whoever has the line to itself, or, in no line, of
// who puts the task in one, which only one at a time does.
unsafe impl<T: Send + Sync> Send for Link<T> {}
// SAFETY: as above.
unsafe impl<T: Send + Sync> Sync for Link<T> {}

const NOTHING: usize = 0;

struct Node<T> {
    /// The task itself, for as long as it is in a line.
    owner: Option<Arc<T>>,
    before: Option<NonNull<T>>,
    behind: Option<NonNull<T>>,
}

impl<T> Link<T> {
    pub const fn new() -> Link<T> {
        Link {
            key: AtomicUsize::new(NOTHING),
            node: UnsafeCell::new(Node {
                owner: None,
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
}

impl<T> Default for Link<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// A task that can wait in line.
///
/// # Safety
///
/// A task has one link, always the same, and no other task has it. Two never put
/// the same task in a line at the same time.
pub unsafe trait Waiter: Sized {
    fn link(&self) -> &Link<Self>;
}

/// A line of tasks in the order they came. They may wait for different
/// things, each known by a number that is not 0.
///
/// It has one reference to each. Who takes a task out gets that, and lets go of
/// the line's lock before dropping it, as it may be the last.
pub struct Waiters<T> {
    first: Option<NonNull<T>>,
    last: Option<NonNull<T>>,
}

// SAFETY: the line has a reference to all that are in it.
unsafe impl<T: Send + Sync> Send for Waiters<T> {}

impl<T: Waiter> Waiters<T> {
    pub const fn new() -> Waiters<T> {
        Waiters {
            first: None,
            last: None,
        }
    }

    /// The node of `waiter`, which is in this line or about to be.
    fn node(&mut self, waiter: NonNull<T>) -> &mut Node<T> {
        // SAFETY: the node of a task in line keeps the task, and one that is about
        // to be is the caller's. The node is the line's, which the caller has to
        // itself, and only one at a time.
        unsafe { &mut *waiter.as_ref().link().node.get() }
    }

    /// Puts `waiter`, which is in no line, at the end.
    pub fn push(&mut self, waiter: Arc<T>, key: usize) {
        let link = waiter.link();
        assert!(key != NOTHING && !link.is_in_line());
        link.key.store(key, Ordering::Relaxed);
        let at = NonNull::from(&*waiter);
        let before = self.last.replace(at);
        *self.node(at) = Node {
            owner: Some(waiter),
            before,
            behind: None,
        };
        match before {
            Some(before) => self.node(before).behind = Some(at),
            None => self.first = Some(at),
        }
    }

    /// Takes out the first, whatever it waits for.
    pub fn pop(&mut self) -> Option<Arc<T>> {
        let first = self.first?;
        Some(self.take_out(first))
    }

    /// Takes out the first that waits for `key`.
    pub fn take_first(&mut self, key: usize) -> Option<Arc<T>> {
        let mut next = self.first;
        while let Some(at) = next {
            // SAFETY: it is in this line.
            let link = unsafe { at.as_ref() }.link();
            if link.key.load(Ordering::Relaxed) == key {
                return Some(self.take_out(at));
            }
            next = self.node(at).behind;
        }
        None
    }

    /// Takes out `waiter`, unless somebody else did. It is in no other line.
    pub fn remove(&mut self, waiter: &T) -> Option<Arc<T>> {
        let is_here = waiter.link().is_in_line();
        is_here.then(|| self.take_out(NonNull::from(waiter)))
    }

    /// Takes out `at`, which is in this line.
    fn take_out(&mut self, at: NonNull<T>) -> Arc<T> {
        let node = self.node(at);
        let (owner, before, behind) = (node.owner.take(), node.before, node.behind);
        match before {
            Some(before) => self.node(before).behind = behind,
            None => self.first = behind,
        }
        match behind {
            Some(behind) => self.node(behind).before = before,
            None => self.last = before,
        }
        let owner = owner.expect("a waiter that is in no line");
        // The last step, as it may wait in another line from here on.
        owner.link().key.store(NOTHING, Ordering::Release);
        owner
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

    // SAFETY: the link is the task's own, and each task is its test's.
    unsafe impl Waiter for Task {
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

    fn number_of(left: Option<Arc<Task>>) -> Option<usize> {
        left.map(|left| left.number)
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
        assert_eq!(left.number, 0);
        let waiter = Arc::downgrade(&left);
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
