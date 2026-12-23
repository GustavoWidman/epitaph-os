//! Whose work is next, when users and their interfaces share the threads that
//! do it.
//!
//! The users that have something to do have a turn one after another, and so
//! have the interfaces of each. A turn is one piece of work. So who has very
//! much to do, or many interfaces, keeps others waiting for one piece a
//! round and no longer.
//!
//! Everybody's packets go through one [`Turns`], which a lock guards. So
//! nothing here allocates, copies or searches: users and interfaces are in no
//! table, and those that have something to do are linked to each other.

use alloc::sync::Arc;

use spin::Mutex;

use crate::chain::{Chain, Link};

/// What one interface has to do.
pub trait Queue {
    type Work;

    /// Takes what is next.
    fn take(&mut self) -> Option<Self::Work>;

    fn is_empty(&self) -> bool;
}

/// Who has interfaces.
pub struct User<Q> {
    /// Its interfaces that have something to do.
    waiting: Mutex<Chain<Seat<Q>>>,
    link: Link<User<Q>>,
}

impl<Q> Default for User<Q> {
    fn default() -> User<Q> {
        User {
            waiting: Mutex::new(Chain::new(|seat| &seat.link)),
            link: Link::default(),
        }
    }
}

/// The place of an interface. What is in its queue is done even if everybody
/// else lets go of it.
///
/// Its locks and those of a [`User`] are only taken by who has the [`Turns`]
/// for themselves, so nobody waits for them.
pub struct Seat<Q> {
    user: Arc<User<Q>>,
    state: Mutex<State<Q>>,
    link: Link<Seat<Q>>,
}

struct State<Q> {
    queue: Q,
    /// It is among those of its user that have something to do.
    waits: bool,
}

impl<Q> Seat<Q> {
    /// One for an interface of `user`, with `queue`, which is empty.
    pub fn new(user: &Arc<User<Q>>, queue: Q) -> Arc<Seat<Q>> {
        Arc::new(Seat {
            user: user.clone(),
            state: Mutex::new(State {
                queue,
                waits: false,
            }),
            link: Link::default(),
        })
    }
}

/// The users that have something to do.
pub struct Turns<Q> {
    waiting: Chain<User<Q>>,
}

impl<Q> Default for Turns<Q> {
    fn default() -> Turns<Q> {
        Turns::new()
    }
}

impl<Q> Turns<Q> {
    pub const fn new() -> Turns<Q> {
        Turns {
            waiting: Chain::new(|user| &user.link),
        }
    }
}

impl<Q: Queue> Turns<Q> {
    /// Has `change` look at the queue of the interface at `seat` or put
    /// something there, for which it gets a turn.
    pub fn with<R>(&mut self, seat: &Arc<Seat<Q>>, change: impl FnOnce(&mut Q) -> R) -> R {
        let mut state = seat.state.lock();
        let result = change(&mut state.queue);
        if !state.waits && !state.queue.is_empty() {
            state.waits = true;
            let mut waiting = seat.user.waiting.lock();
            if waiting.is_empty() {
                self.waiting.push(seat.user.clone());
            }
            waiting.push(seat.clone());
        }
        result
    }

    /// The next piece of work.
    pub fn next_work(&mut self) -> Option<Q::Work> {
        while let Some(user) = self.waiting.take() {
            let mut waiting = user.waiting.lock();
            let Some(seat) = waiting.take() else {
                continue;
            };
            let mut state = seat.state.lock();
            let work = state.queue.take();
            state.waits = !state.queue.is_empty();
            if state.waits {
                waiting.push(seat.clone());
            }
            if !waiting.is_empty() {
                self.waiting.push(user.clone());
            }
            if work.is_some() {
                return work;
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{collections::VecDeque, vec::Vec};

    impl Queue for VecDeque<&'static str> {
        type Work = &'static str;

        fn take(&mut self) -> Option<&'static str> {
            self.pop_front()
        }

        fn is_empty(&self) -> bool {
            VecDeque::is_empty(self)
        }
    }

    type Names = VecDeque<&'static str>;

    fn user() -> Arc<User<Names>> {
        Arc::default()
    }

    fn seat(user: &Arc<User<Names>>) -> Arc<Seat<Names>> {
        Seat::new(user, VecDeque::new())
    }

    fn put(turns: &mut Turns<Names>, seat: &Arc<Seat<Names>>, work: &[&'static str]) {
        turns.with(seat, |queue| queue.extend(work));
    }

    fn rest(turns: &mut Turns<Names>) -> Vec<&'static str> {
        core::iter::from_fn(|| turns.next_work()).collect()
    }

    #[test]
    fn interfaces_have_turns() {
        let mut turns = Turns::new();
        let user = user();
        let (one, two) = (seat(&user), seat(&user));
        put(&mut turns, &one, &["a1", "a2", "a3"]);
        put(&mut turns, &two, &["b1"]);
        assert_eq!(turns.next_work(), Some("a1"));
        put(&mut turns, &two, &["b2"]);
        assert_eq!(rest(&mut turns), ["b1", "a2", "b2", "a3"]);
        assert_eq!(turns.next_work(), None);
        put(&mut turns, &two, &["b3"]);
        assert_eq!(rest(&mut turns), ["b3"]);
    }

    /// However many interfaces a user has, another waits for one piece.
    #[test]
    fn users_have_turns_before_interfaces() {
        let mut turns = Turns::new();
        let (they, other) = (user(), user());
        let many: Vec<_> = (0..100).map(|_| seat(&they)).collect();
        for seat in &many {
            put(&mut turns, seat, &["theirs", "theirs"]);
        }
        let own = seat(&other);
        for _ in 0..10 {
            put(&mut turns, &own, &["own"]);
            let next = [turns.next_work(), turns.next_work()];
            assert!(next.contains(&Some("own")), "{next:?}");
        }
        assert_eq!(rest(&mut turns).len(), 200 - 10);
    }

    /// To look at a queue gives no turn, and neither does an empty one.
    #[test]
    fn who_has_nothing_to_do_has_no_turn() {
        let mut turns = Turns::new();
        let (one, two) = (seat(&user()), seat(&user()));
        assert_eq!(turns.with(&one, |queue| queue.len()), 0);
        put(&mut turns, &two, &["b1"]);
        turns.with(&two, |queue| queue.clear());
        assert_eq!(turns.next_work(), None);
        put(&mut turns, &two, &["b2"]);
        assert_eq!(rest(&mut turns), ["b2"]);
    }

    #[test]
    fn what_is_asked_for_is_done_after_the_seat_is_gone() {
        let mut turns = Turns::new();
        let user = user();
        let (one, two) = (seat(&user), seat(&user));
        put(&mut turns, &one, &["a1", "a2"]);
        put(&mut turns, &two, &["b1"]);
        let gone = Arc::downgrade(&one);
        drop(one);
        assert_eq!(rest(&mut turns), ["a1", "b1", "a2"]);
        assert!(gone.upgrade().is_none());
        drop(two);
        assert_eq!(Arc::strong_count(&user), 1);
    }
}
