extern crate std;

use std::{collections::BTreeMap, vec, vec::Vec};

use super::*;

const NONE: Rank = Rank::NOTHING;
const PLAIN: Rank = Rank::ORDINARY;
const IDLE: Rank = Rank::IDLE;

/// The rank of real-time priority `priority`.
fn real(priority: u8) -> Rank {
    Rank::from_bits(PLAIN.to_bits() + priority)
}

type Numbers = Locks<u32, u32>;

fn wait(locks: &mut Numbers, key: u32, owner: u32, task: u32, rank: Rank) -> Lent<u32> {
    let lent = locks.wait(key, &owner, &task, rank);
    lent.expect("no deadlock")
}

#[test]
fn the_best_waiter_is_next_and_equals_go_by_time() {
    let mut locks = Numbers::new();
    for (task, rank) in [
        (2, IDLE),
        (3, PLAIN),
        (4, real(5)),
        (5, real(9)),
        (6, real(5)),
    ] {
        wait(&mut locks, 7, 1, task, rank);
    }
    let mut order = Vec::new();
    while let Some((task, _)) = locks.hand_over(7, false) {
        order.push(task);
    }
    assert_eq!(order, [5, 4, 6, 2, 3]);
    assert!(locks.locks.is_empty() && locks.parts.is_empty());
}

#[test]
fn only_a_real_time_rank_is_lent() {
    let mut locks = Numbers::new();
    assert_eq!(wait(&mut locks, 7, 1, 2, PLAIN), []);
    assert_eq!(wait(&mut locks, 7, 1, 3, real(4)), [(1, real(4))]);
    assert_eq!(wait(&mut locks, 7, 1, 4, real(3)), []);
    assert_eq!(locks.leave(&3), Some(vec![(1, real(3))]));
    assert_eq!(locks.leave(&4), Some(vec![(1, NONE)]));
    assert_eq!(locks.leave(&4), None);
}

#[test]
fn a_new_owner_is_lent_what_the_old_one_was() {
    let mut locks = Numbers::new();
    wait(&mut locks, 7, 1, 2, real(4));
    wait(&mut locks, 7, 1, 3, real(4));
    let lent = vec![(1, NONE), (2, real(4))];
    assert_eq!(locks.hand_over(7, false), Some((2, lent)));
    assert_eq!(locks.owner(7), Some(&2));
    assert_eq!(locks.hand_over(7, false), Some((3, vec![(2, NONE)])));
    assert_eq!(locks.owner(7), None);
}

#[test]
fn a_rank_goes_along_the_chain_and_back() {
    let mut locks = Numbers::new();
    wait(&mut locks, 10, 1, 2, PLAIN);
    wait(&mut locks, 10, 1, 9, real(1));
    wait(&mut locks, 20, 2, 3, PLAIN);
    let lent = wait(&mut locks, 30, 3, 4, real(8));
    assert_eq!(lent, [(3, real(8)), (2, real(8)), (1, real(8))]);
    assert_eq!(locks.next(10), Some(&2));
    let lent = locks.leave(&4);
    assert_eq!(lent, Some(vec![(3, NONE), (2, NONE), (1, real(1))]));
    assert_eq!(locks.next(10), Some(&9));
}

#[test]
fn a_waiter_of_another_rank_is_sorted_anew() {
    let mut locks = Numbers::new();
    wait(&mut locks, 7, 1, 2, real(2));
    wait(&mut locks, 7, 1, 3, PLAIN);
    assert_eq!(locks.rerank(&3, real(6)), [(1, real(6))]);
    assert_eq!(locks.next(7), Some(&3));
    assert_eq!(locks.rerank(&3, PLAIN), [(1, real(2))]);
    assert_eq!(locks.next(7), Some(&2));
    assert_eq!(locks.rerank(&1, real(9)), []);
}

#[test]
fn nobody_waits_for_itself() {
    let mut locks = Numbers::new();
    assert_eq!(locks.wait(7, &1, &1, PLAIN), Err(Deadlock));
    wait(&mut locks, 10, 1, 2, PLAIN);
    wait(&mut locks, 20, 2, 3, PLAIN);
    assert_eq!(locks.wait(30, &3, &1, PLAIN), Err(Deadlock));
    assert!(!locks.locks.contains_key(&30));
    wait(&mut locks, 30, 3, 4, PLAIN);
}

#[test]
fn a_chain_has_a_limit() {
    let mut locks = Numbers::new();
    let longest = LONGEST_CHAIN as u32;
    for task in 0..longest {
        wait(&mut locks, task, task, task + 1, PLAIN);
    }
    // From here the owners `longest`, `longest - 1` ... 1 wait themselves.
    wait(&mut locks, longest, longest, longest + 1, PLAIN);
    let over = locks.wait(longest + 1, &(longest + 1), &(longest + 2), PLAIN);
    assert_eq!(over, Err(Deadlock));
}

#[test]
fn a_rank_is_passed_on_no_further_than_the_limit() {
    let mut locks = Numbers::new();
    let longest = LONGEST_CHAIN as u32;
    // Each owner waits only once somebody waits for it, so no call finds a
    // long chain ahead.
    let end = 2 * longest;
    for task in 0..=end {
        wait(&mut locks, task, task + 1, task, PLAIN);
    }
    let lent = |from, rank| Vec::from_iter((from..from + longest).map(|task| (task, rank)));
    assert_eq!(locks.rerank(&0, real(3)), lent(1, real(3)));
    // A later call goes on where that one ended.
    let (next, late) = (longest + 1, end + 2);
    let more = wait(&mut locks, late, next, late, PLAIN);
    assert_eq!(more, lent(next, real(3)));
    assert_eq!(locks.leave(&0), Some(lent(1, NONE)));
    assert_eq!(locks.leave(&late), Some(lent(next, NONE)));
}

#[test]
fn an_unsettled_lock_stays_known_without_waiters() {
    let mut locks = Numbers::new();
    wait(&mut locks, 7, 1, 2, PLAIN);
    assert_eq!(locks.first_owned(&1), Some(7));
    assert_eq!(locks.hand_over(7, true), Some((2, vec![])));
    assert_eq!((locks.first_owned(&1), locks.owner(7)), (None, Some(&2)));
    assert!(locks.is_unsettled(7));
    assert_eq!(locks.hand_over(7, false), None);
    wait(&mut locks, 7, 99, 3, PLAIN);
    assert_eq!(locks.leave(&3), Some(vec![]));
    locks.settle(7);
    assert_eq!(locks.owner(7), None);
    assert!(locks.parts.is_empty());
}

/// What the tasks would find out with all of it before them.
#[derive(Default)]
struct Model {
    /// The owner, and the waiters in the order they came or were last sorted.
    locks: BTreeMap<u32, (u32, Vec<u32>)>,
    ranks: BTreeMap<u32, Rank>,
    lent: BTreeMap<u32, Rank>,
}

impl Model {
    fn waits_as(&self, task: u32) -> Rank {
        let lent = self.lent.get(&task).copied().unwrap_or(NONE);
        self.ranks[&task].max(lent).max(PLAIN)
    }

    /// What each owner should be lent, by looking until nothing changes.
    fn settle(&self) -> BTreeMap<u32, Rank> {
        let mut lent = BTreeMap::<u32, Rank>::new();
        loop {
            let mut next = BTreeMap::<u32, Rank>::new();
            for (owner, waiters) in self.locks.values() {
                for task in waiters {
                    let theirs = lent.get(task).copied().unwrap_or(NONE);
                    let rank = self.ranks[task].max(theirs);
                    if rank.is_realtime() {
                        let best = next.entry(*owner).or_insert(NONE);
                        *best = rank.max(*best);
                    }
                }
            }
            if next == lent {
                return lent;
            }
            lent = next;
        }
    }

    fn apply(&mut self, changes: Lent<u32>) {
        for (task, rank) in changes {
            match rank {
                NONE => self.lent.remove(&task),
                rank => self.lent.insert(task, rank),
            };
        }
    }

    fn waits(&self, task: u32) -> Option<u32> {
        let holds = |waiters: &Vec<u32>| waiters.contains(&task);
        let mut locks = self.locks.iter();
        locks.find_map(|(key, (_, waiters))| holds(waiters).then_some(*key))
    }

    fn is_reached(&self, from: u32, task: u32) -> bool {
        let next = self.waits(from).map(|key| self.locks[&key].0);
        from == task || next.is_some_and(|next| self.is_reached(next, task))
    }
}

#[test]
fn random_calls_agree_with_a_model() {
    const TASKS: u32 = 9;
    const KEYS: u32 = 6;
    let mut state = 1u64;
    let mut random = move |below: u32| {
        state = state
            .wrapping_mul(0x5851_f42d_4c95_7f2d)
            .wrapping_add(0x1405_7b7e_f767_814f);
        (state >> 33) as u32 % below
    };
    let ranks = [IDLE, PLAIN, PLAIN, real(1), real(2), real(3)];
    let mut locks = Numbers::new();
    let mut model = Model::default();
    model.ranks.extend((0..TASKS).map(|task| (task, PLAIN)));
    let (mut waits, mut deadlocks, mut handed) = (0, 0, 0);
    for _ in 0..50_000 {
        let (task, key) = (random(TASKS), random(KEYS));
        match random(6) {
            0..=2 if model.waits(task).is_none() => {
                let owner = model.locks.get(&key).map_or(random(TASKS), |lock| lock.0);
                let result = locks.wait(key, &owner, &task, model.ranks[&task]);
                assert_eq!(result.is_err(), model.is_reached(owner, task));
                let Ok(changes) = result else {
                    deadlocks += 1;
                    continue;
                };
                let lock = model.locks.entry(key).or_insert((owner, Vec::new()));
                lock.1.push(task);
                model.apply(changes);
                waits += 1;
            }
            3 => {
                let left = locks.leave(&task);
                assert_eq!(left.is_some(), model.waits(task).is_some());
                for (_, waiters) in model.locks.values_mut() {
                    waiters.retain(|waiter| *waiter != task);
                }
                model.apply(left.unwrap_or_default());
            }
            4 => {
                let best = model.locks.get(&key).map(|(_, waiters)| {
                    let best = waiters.iter().map(|task| model.waits_as(*task)).max();
                    (waiters.clone(), best)
                });
                let Some((new, changes)) = locks.hand_over(key, false) else {
                    assert_eq!(best, None);
                    continue;
                };
                let (waiters, best) = best.expect("a lock of the model");
                assert!(waiters.contains(&new));
                assert_eq!(Some(model.waits_as(new)), best);
                let lock = model.locks.get_mut(&key).expect("a lock of the model");
                lock.0 = new;
                lock.1.retain(|waiter| *waiter != new);
                model.apply(changes);
                handed += 1;
            }
            5 => {
                let rank = ranks[random(ranks.len() as u32) as usize];
                model.ranks.insert(task, rank);
                model.apply(locks.rerank(&task, rank));
            }
            _ => continue,
        }
        model.locks.retain(|_, (_, waiters)| !waiters.is_empty());
        assert_eq!(model.lent, model.settle());
        let owners: Vec<_> = locks
            .locks
            .iter()
            .map(|(key, of)| (*key, of.owner))
            .collect();
        let wanted: Vec<_> = model.locks.iter().map(|(key, of)| (*key, of.0)).collect();
        assert_eq!(owners, wanted);
        let is_idle = |part: &Part<u32>| part.owns.is_empty() && part.waits.is_none();
        assert!(!locks.parts.values().any(is_idle));
    }
    assert!(waits > 5_000 && deadlocks > 500 && handed > 2_000);
}
