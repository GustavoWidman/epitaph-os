//! Who hears of an open file description going away.

use alloc::{boxed::Box, collections::BTreeMap, sync::Arc, vec::Vec};
use core::ops::{Bound, RangeBounds};

use crate::file::Watcher;

/// The hooks of one description, each known by its address. Most descriptions
/// have none and most others one, which takes no memory of its own.
#[derive(Default)]
pub(crate) enum Hooks {
    #[default]
    None,
    One(Arc<dyn Watcher>),
    /// Two at some time. The map itself would make every description larger.
    #[allow(clippy::box_collection)]
    Many(Box<BTreeMap<usize, Arc<dyn Watcher>>>),
}

impl Hooks {
    /// Adds `hook`, unless it is there.
    pub fn add(&mut self, hook: Arc<dyn Watcher>) {
        let address = address_of(&hook);
        *self = match core::mem::take(self) {
            Hooks::None => Hooks::One(hook),
            Hooks::One(one) if address_of(&one) == address => Hooks::One(one),
            Hooks::One(one) => {
                let both = [(address_of(&one), one), (address, hook)];
                Hooks::Many(Box::new(BTreeMap::from(both)))
            }
            Hooks::Many(mut many) => {
                many.insert(address, hook);
                Hooks::Many(many)
            }
        };
    }

    /// Takes out `hook`, and gives it to the caller if it was there.
    pub fn remove(&mut self, hook: &Arc<dyn Watcher>) -> Option<Arc<dyn Watcher>> {
        let address = address_of(hook);
        match self {
            Hooks::One(one) if address_of(one) == address => {}
            Hooks::None | Hooks::One(_) => return None,
            Hooks::Many(many) => return many.remove(&address),
        }
        match core::mem::take(self) {
            Hooks::One(one) => Some(one),
            _ => None,
        }
    }

    /// Up to `most` of those after `last`, which goes on to the last of them;
    /// `None` at the end.
    pub fn next(&self, last: &mut Bound<usize>, most: usize) -> Option<Vec<Arc<dyn Watcher>>> {
        let rest = (*last, Bound::Unbounded);
        let mut next = Vec::new();
        let mut take = |address, hook: &Arc<dyn Watcher>| {
            next.push(hook.clone());
            *last = Bound::Excluded(address);
        };
        match self {
            Hooks::None => {}
            Hooks::One(one) => {
                let address = address_of(one);
                if rest.contains(&address) {
                    take(address, one);
                }
            }
            Hooks::Many(many) => {
                let rest = many.range(rest).take(most);
                rest.for_each(|(&address, hook)| take(address, hook));
            }
        }
        (!next.is_empty()).then_some(next)
    }

    /// Tells all of them that the description goes away.
    pub fn release(self) {
        match self {
            Hooks::None => {}
            Hooks::One(one) => one.released(),
            Hooks::Many(many) => many.into_values().for_each(|hook| hook.released()),
        }
    }
}

fn address_of(hook: &Arc<dyn Watcher>) -> usize {
    Arc::as_ptr(hook).cast::<()>() as usize
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::file::PollEvents;

    #[derive(Default)]
    struct Hook(AtomicUsize);

    impl Watcher for Hook {
        fn wake(self: Arc<Self>, _events: PollEvents) {}

        fn released(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn some(count: usize) -> Vec<Arc<Hook>> {
        (0..count).map(|_| Arc::default()).collect()
    }

    /// The addresses of all in `hooks`, looked up `most` at a time.
    fn all(hooks: &Hooks, most: usize) -> Vec<usize> {
        let (mut last, mut all) = (Bound::Unbounded, Vec::new());
        while let Some(next) = hooks.next(&mut last, most) {
            assert!(next.len() <= most);
            all.extend(next.iter().map(address_of));
        }
        all
    }

    fn addresses(of: &[Arc<Hook>]) -> Vec<usize> {
        let mut all: Vec<usize> = of
            .iter()
            .map(|hook| address_of(&(hook.clone() as Arc<dyn Watcher>)))
            .collect();
        all.sort_unstable();
        all
    }

    #[test]
    fn each_is_there_once_until_it_is_taken_out() {
        for count in 0..5 {
            let mut hooks = Hooks::default();
            let mut there = some(count);
            for hook in there.iter().chain(&there) {
                hooks.add(hook.clone());
            }
            for most in 1..4 {
                assert_eq!(all(&hooks, most), addresses(&there));
            }
            let stranger: Arc<dyn Watcher> = Arc::new(Hook::default());
            assert!(hooks.remove(&stranger).is_none());
            while let Some(hook) = there.pop() {
                let hook: Arc<dyn Watcher> = hook;
                assert!(hooks.remove(&hook).is_some());
                assert!(hooks.remove(&hook).is_none());
                assert_eq!(all(&hooks, 2), addresses(&there));
            }
        }
    }

    #[test]
    fn those_that_are_left_are_told_once() {
        for count in 1..5 {
            let mut hooks = Hooks::default();
            let there = some(count);
            there.iter().for_each(|hook| hooks.add(hook.clone()));
            let first: Arc<dyn Watcher> = there[0].clone();
            drop(hooks.remove(&first));
            hooks.release();
            let told: Vec<usize> = there
                .iter()
                .map(|it| it.0.load(Ordering::Relaxed))
                .collect();
            assert_eq!(told[0], 0);
            assert!(told[1..].iter().all(|&told| told == 1));
        }
    }
}
