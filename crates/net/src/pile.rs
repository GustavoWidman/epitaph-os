//! Interfaces that stand on each other. Many ways can lead through such a
//! pile: a bridge can have hundreds of VLANs of one link as its ports, and
//! the next bridge hundreds of VLANs of that one. A walk through it comes to
//! each interface once all the same.

use alloc::collections::BTreeMap;

/// Shows its second argument each interface that is one step from the first:
/// down to what that stands on, or up to what stands on it. No step leads
/// back to where a walk has been.
pub type Step<T> = dyn Fn(&T, &mut dyn FnMut(&T));

/// What a walk from one interface comes to, itself included.
pub struct Reach<T> {
    /// How many interfaces are on the longest way from each. The addresses
    /// only tell them apart.
    longest: BTreeMap<*const T, usize>,
    most: usize,
}

impl<T> Reach<T> {
    pub fn of(start: &T, step: &Step<T>) -> Reach<T> {
        let mut reach = Reach {
            longest: BTreeMap::new(),
            most: 0,
        };
        reach.most = reach.walk(start, step);
        reach
    }

    fn walk(&mut self, from: &T, step: &Step<T>) -> usize {
        if let Some(&longest) = self.longest.get(&core::ptr::from_ref(from)) {
            return longest;
        }
        let mut longest = 0;
        step(from, &mut |next| {
            longest = longest.max(self.walk(next, step))
        });
        self.longest.insert(from, longest + 1);
        longest + 1
    }

    /// How many interfaces are on the longest way, the first included.
    pub fn longest(&self) -> usize {
        self.most
    }

    pub fn contains(&self, interface: &T) -> bool {
        self.longest.contains_key(&core::ptr::from_ref(interface))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{rc::Rc, vec::Vec};
    use core::cell::Cell;

    #[derive(Default)]
    struct Node {
        below: Vec<Rc<Node>>,
        visits: Cell<usize>,
    }

    fn on(below: &[&Rc<Node>]) -> Rc<Node> {
        Rc::new(Node {
            below: below.iter().map(|node| Rc::clone(node)).collect(),
            visits: Cell::new(0),
        })
    }

    fn down(node: &Node, visit: &mut dyn FnMut(&Node)) {
        node.visits.set(node.visits.get() + 1);
        node.below.iter().for_each(|below| visit(below));
    }

    #[test]
    fn one_alone() {
        let (one, other) = (on(&[]), on(&[]));
        let reach = Reach::of(&*one, &down);
        assert_eq!(reach.longest(), 1);
        assert!(reach.contains(&one));
        assert!(!reach.contains(&other));
    }

    #[test]
    fn the_longest_way_counts() {
        let ground = on(&[]);
        let step = on(&[&ground]);
        for order in [[&ground, &step], [&step, &ground]] {
            let top = on(&order);
            assert_eq!(Reach::of(&*top, &down).longest(), 3);
        }
    }

    #[test]
    fn each_is_visited_once() {
        let ground = on(&[]);
        let mut top = ground.clone();
        let mut all = alloc::vec![top.clone()];
        for _ in 0..3 {
            let links: Vec<_> = (0..1000).map(|_| on(&[&top])).collect();
            top = on(&links.iter().collect::<Vec<_>>());
            all.extend(links);
            all.push(top.clone());
        }
        let reach = Reach::of(&*top, &down);
        assert_eq!(reach.longest(), 7);
        assert!(reach.contains(&ground));
        assert!(all.iter().all(|node| node.visits.get() == 1));
    }
}
