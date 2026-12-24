//! A queue of shared things that are linked through themselves. It takes no
//! memory of its own, and each step takes the same time however many wait.

use alloc::sync::Arc;

use lock::Mutex;

/// What leads from a thing to the one behind it. A thing needs one for each
/// [`Chain`] that it can be in at the same time.
///
/// Only the chain looks at it, which whoever changes the chain has for
/// themselves, so nobody ever waits for this lock.
pub struct Link<T>(Mutex<Option<Arc<T>>>);

impl<T> Default for Link<T> {
    fn default() -> Link<T> {
        Link(Mutex::new(None))
    }
}

/// Things that wait, each in it at most once.
pub struct Chain<T> {
    /// The first and the last.
    ends: Option<(Arc<T>, Arc<T>)>,
    len: usize,
    link: fn(&T) -> &Link<T>,
}

impl<T> Chain<T> {
    /// An empty one, whose things are linked by what `link` finds in them.
    pub const fn new(link: fn(&T) -> &Link<T>) -> Chain<T> {
        Chain {
            ends: None,
            len: 0,
            link,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.ends.is_none()
    }

    pub fn len(&self) -> usize {
        self.len
    }

    /// Puts `new`, which is not in it, behind the others.
    pub fn push(&mut self, new: Arc<T>) {
        // One that is in it leads to the next, or is the last: put in again,
        // it would cut off what is behind it, or lead to itself.
        debug_assert!((self.link)(&new).0.lock().is_none(), "it is in a chain");
        debug_assert!(
            !matches!(&self.ends, Some((_, last)) if Arc::ptr_eq(last, &new)),
            "it is the last of the chain"
        );
        let first = match self.ends.take() {
            Some((first, last)) => {
                *(self.link)(&last).0.lock() = Some(new.clone());
                first
            }
            None => new.clone(),
        };
        self.ends = Some((first, new));
        self.len += 1;
    }

    /// Takes the first.
    pub fn take(&mut self) -> Option<Arc<T>> {
        let (first, last) = self.ends.take()?;
        let next = (self.link)(&first).0.lock().take();
        self.ends = next.map(|next| (next, last));
        self.len -= 1;
        Some(first)
    }
}

impl<T> Drop for Chain<T> {
    /// One after the other: each has the next, and a long chain that went at
    /// once would need as deep a stack.
    fn drop(&mut self) {
        while self.take().is_some() {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[derive(Default)]
    struct Thing {
        name: usize,
        one: Link<Thing>,
        other: Link<Thing>,
    }

    fn things(count: usize) -> Vec<Arc<Thing>> {
        let thing = |name| Thing {
            name,
            ..Thing::default()
        };
        (0..count).map(|name| Arc::new(thing(name))).collect()
    }

    fn rest(chain: &mut Chain<Thing>) -> Vec<usize> {
        core::iter::from_fn(|| chain.take())
            .map(|thing| thing.name)
            .collect()
    }

    #[test]
    fn who_comes_first_goes_first() {
        let things = things(4);
        let mut chain = Chain::new(|thing: &Thing| &thing.one);
        assert!(chain.is_empty() && chain.take().is_none());
        things[..3]
            .iter()
            .for_each(|thing| chain.push(thing.clone()));
        assert_eq!(chain.len(), 3);
        assert_eq!(chain.take().unwrap().name, 0);
        chain.push(things[3].clone());
        chain.push(things[0].clone());
        assert_eq!(rest(&mut chain), [1, 2, 3, 0]);
        assert!(chain.is_empty());
        assert_eq!(chain.len(), 0);
        chain.push(things[2].clone());
        assert_eq!(rest(&mut chain), [2]);
        // Nothing is left of it.
        assert!(things.iter().all(|thing| Arc::strong_count(thing) == 1));
    }

    #[test]
    fn a_thing_waits_in_two_chains() {
        let things = things(3);
        let mut one = Chain::new(|thing: &Thing| &thing.one);
        let mut other = Chain::new(|thing: &Thing| &thing.other);
        for thing in &things {
            one.push(thing.clone());
        }
        for thing in things.iter().rev() {
            other.push(thing.clone());
        }
        assert_eq!(rest(&mut one), [0, 1, 2]);
        assert_eq!(rest(&mut other), [2, 1, 0]);
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "it is in a chain")]
    fn nothing_comes_in_twice() {
        let things = things(2);
        let mut chain = Chain::new(|thing: &Thing| &thing.one);
        for thing in [&things[0], &things[1], &things[0]] {
            chain.push(thing.clone());
        }
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "it is the last of the chain")]
    fn the_last_does_not_follow_itself() {
        let things = things(1);
        let mut chain = Chain::new(|thing: &Thing| &thing.one);
        chain.push(things[0].clone());
        chain.push(things[0].clone());
    }

    #[test]
    fn a_long_chain_goes_without_a_deep_stack() {
        let mut chain = Chain::new(|thing: &Thing| &thing.one);
        things(1 << 20)
            .into_iter()
            .for_each(|thing| chain.push(thing));
        assert_eq!(chain.len(), 1 << 20);
        drop(chain);
    }
}
