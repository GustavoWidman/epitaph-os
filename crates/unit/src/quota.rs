//! How many connections those who talk to the manager may hold open.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub total: usize,
    /// For everybody but root, who keeps the rest.
    pub others: usize,
    /// For each user but root.
    pub each: usize,
}

#[derive(Default)]
struct Held {
    total: usize,
    users: HashMap<u32, usize>,
}

/// The places of one kind of connection.
#[derive(Clone)]
pub struct Quota {
    limits: Limits,
    held: Rc<RefCell<Held>>,
}

/// A connection's place, which is free again once this is dropped.
pub struct Place {
    uid: u32,
    held: Rc<RefCell<Held>>,
}

impl Quota {
    pub fn new(limits: Limits) -> Quota {
        Quota {
            limits,
            held: Rc::default(),
        }
    }

    /// A place for a connection of the user `uid`, if there is one.
    pub fn take(&self, uid: u32) -> Option<Place> {
        let mut held = self.held.borrow_mut();
        let own = held.users.get(&uid).copied().unwrap_or(0);
        let others = held.total - held.users.get(&0).copied().unwrap_or(0);
        let fits = held.total < self.limits.total
            && (uid == 0 || others < self.limits.others && own < self.limits.each);
        if !fits {
            return None;
        }
        held.total += 1;
        held.users.insert(uid, own + 1);
        Some(Place {
            uid,
            held: self.held.clone(),
        })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut held = self.held.borrow_mut();
        held.total -= 1;
        if let Some(own) = held.users.get_mut(&self.uid) {
            *own -= 1;
            if *own == 0 {
                held.users.remove(&self.uid);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quota() -> Quota {
        Quota::new(Limits {
            total: 8,
            others: 6,
            each: 4,
        })
    }

    fn fill(quota: &Quota, uid: u32) -> Vec<Place> {
        std::iter::from_fn(|| quota.take(uid)).collect()
    }

    #[test]
    fn one_user_leaves_places_for_another_and_for_root() {
        let quota = quota();
        let first = fill(&quota, 1000);
        assert_eq!(first.len(), 4);
        let second = fill(&quota, 1001);
        assert_eq!(second.len(), 2);
        assert!(quota.take(1002).is_none());
        assert_eq!(fill(&quota, 0).len(), 2);
    }

    #[test]
    fn root_may_have_every_place() {
        let quota = quota();
        let _root = fill(&quota, 0);
        assert_eq!(_root.len(), 8);
        assert!(quota.take(1000).is_none());
    }

    #[test]
    fn a_dropped_place_is_free_again() {
        let quota = quota();
        for _ in 0..100 {
            assert_eq!(fill(&quota, 1000).len(), 4);
        }
        let held = quota.held.borrow();
        assert_eq!((held.total, held.users.len()), (0, 0));
    }
}
