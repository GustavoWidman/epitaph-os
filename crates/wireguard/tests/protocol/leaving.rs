//! One kernel leaves its peers to the next one, which has to go on with the
//! same keys. Two messages with one counter would give a key away, so
//! whatever the two kernels do, and in whatever order, no counter may go out
//! twice.

use std::{
    collections::{HashMap, HashSet},
    sync::{
        atomic::{AtomicBool, Ordering},
        Barrier, Mutex,
    },
    thread,
};

use net::Instant;
use wireguard::{
    message::{Data, Kind},
    transport::{Keypair, LeftKey, REJECT_AFTER_MESSAGES},
    Secret,
};

use crate::ends::{millis, seconds, Random, Weather, World};

const NOW: Instant = Instant(1_000_000_000);

fn key(next: u64) -> Keypair {
    Keypair::again(LeftKey {
        initiator: true,
        local: 1,
        remote: 2,
        born: NOW,
        sending: Some(Secret::copy(&[1; 32])),
        receiving: Secret::copy(&[2; 32]),
        next,
    })
}

fn again(left: LeftKey<&Secret<32>>) -> Keypair {
    Keypair::again(left.map(Secret::clone))
}

/// What the kernels do with a key, one after the other.
#[derive(Clone, Copy, Debug)]
enum Step {
    /// The one that leaves sends some more, also when the next one runs.
    OldSends(u64),
    NewSends(u64),
    /// The one that runs last writes a record.
    Leaves,
    /// It gives the start up, and lets go of the record.
    Stays,
    /// The next one starts from the last record.
    Jumps,
}

const STEPS: [Step; 6] = [
    Step::OldSends(1),
    Step::OldSends(3),
    Step::NewSends(2),
    Step::Leaves,
    Step::Stays,
    Step::Jumps,
];

/// The kernels that ran with one key, the last of which runs now, and the
/// counters that all of them gave out.
struct Kernels {
    keys: Vec<Keypair>,
    record: Option<Keypair>,
    used: HashSet<u64>,
}

impl Kernels {
    fn sends(&mut self, which: usize, count: u64) {
        if let Some(first) = self.keys[which].take(count, NOW) {
            for counter in first..first + count {
                assert!(self.used.insert(counter), "{counter} went out twice");
            }
        }
    }

    fn does(&mut self, step: Step) {
        let last = self.keys.len() - 1;
        match step {
            Step::OldSends(count) => self.sends(last.saturating_sub(1), count),
            Step::NewSends(count) => self.sends(last, count),
            Step::Leaves => self.record = Some(again(self.keys[last].leave(true))),
            Step::Stays => {
                self.record = None;
                self.keys[last].stay();
            }
            Step::Jumps => self.keys.extend(self.record.take()),
        }
    }
}

/// Every order of eight steps. Each kernel can still send when a later one
/// runs.
#[test]
fn no_counter_goes_out_twice_in_any_order() {
    const LENGTH: u32 = 8;
    let mut most = 0;
    for order in 0..STEPS.len().pow(LENGTH) {
        let mut kernels = Kernels {
            keys: vec![key(5)],
            record: None,
            used: HashSet::new(),
        };
        let mut left = order;
        for _ in 0..LENGTH {
            kernels.does(STEPS[left % STEPS.len()]);
            left /= STEPS.len();
        }
        most = most.max(kernels.keys.len());
        // Who runs last can go on, unless it has just left.
        let last = kernels.keys.len() - 1;
        let highest = kernels.used.iter().max().copied();
        kernels.keys[last].stay();
        let next = kernels.keys[last].take(1, NOW).expect("a counter");
        assert!(highest.is_none_or(|highest| next > highest));
    }
    assert_eq!(most, 1 + LENGTH as usize / 2);
}

/// Threads that seal while the record is written, and go on when the next
/// kernel runs.
#[test]
fn no_counter_goes_out_twice_under_threads() {
    const THREADS: usize = 3;
    const ROUNDS: usize = 3000;
    let mut beside = 0;
    for round in 0..ROUNDS {
        let old = key(0);
        let used = Mutex::new(Vec::new());
        let start = Barrier::new(THREADS + 1);
        let is_over = AtomicBool::new(false);
        let next = thread::scope(|scope| {
            for thread in 0..THREADS {
                let (old, used, start, is_over) = (&old, &used, &start, &is_over);
                scope.spawn(move || {
                    let count = 1 + thread as u64;
                    let mut own = Vec::new();
                    start.wait();
                    while !is_over.load(Ordering::Relaxed) {
                        own.extend(old.take(count, NOW).map(|first| first..first + count));
                    }
                    used.lock().unwrap().extend(own);
                });
            }
            start.wait();
            (0..round % 200).for_each(|_| std::hint::spin_loop());
            let next = again(old.leave(true));
            // They have time to send after that.
            thread::yield_now();
            is_over.store(true, Ordering::Relaxed);
            next
        });
        let first = next.take(1, NOW).expect("a counter");
        let mut used = used.into_inner().unwrap();
        used.sort_by_key(|range| range.start);
        // Each counter below that of the next kernel went out once, as the
        // number goes up only with one that goes out.
        let mut end = 0;
        for range in &used {
            assert_eq!(range.start, end, "a counter went out twice or never");
            end = range.end;
        }
        assert_eq!(end, first);
        beside += usize::from(!used.is_empty());
    }
    assert!(beside > ROUNDS / 10, "nobody sent beside the record");
}

/// Two records of one kernel say the same, as nothing leaves between them.
#[test]
fn a_record_can_be_written_again() {
    let old = key(7);
    assert_eq!(old.leave(true).next, 7);
    assert_eq!(old.take(1, NOW), None);
    assert_eq!(old.leave(true).next, 7);
    old.stay();
    assert_eq!(old.take(2, NOW), Some(7));
    old.stay();
    assert_eq!(old.leave(true).next, 9);
}

/// A key that seals no more does not come back as one that does, and nor does
/// one that is used up.
#[test]
fn a_key_that_ended_stays_so() {
    let old = key(7);
    old.stop_sealing();
    let left = old.leave(true);
    assert!(left.sending.is_none());
    assert_eq!(again(left).take(1, NOW), None);
    old.stay();
    assert_eq!(old.take(1, NOW), None);

    let old = key(7);
    assert!(old.leave(false).sending.is_none());

    let old = key(REJECT_AFTER_MESSAGES);
    let next = again(old.leave(true));
    assert_eq!(next.take(1, NOW), None);

    let next = again(key(7).leave(true));
    assert!(next.opens(NOW + seconds(179)) && !next.opens(NOW + seconds(180)));
    assert_eq!(next.take(1, NOW + seconds(180)), None);
}

/// Every message of data has another counter than all others with its key.
fn check_counters(world: &World) {
    let mut seen = HashMap::new();
    for (at, letter) in &world.log {
        if letter.kind() == Kind::Data {
            let header = Data::read(letter.message.first_chunk().unwrap());
            let place = (letter.to.port, header.receiver, header.counter);
            let before = seen.insert(place, (*at, letter.message.clone()));
            assert!(before.is_none(), "{place:?} at {at:?} and before");
        }
    }
}

/// Neither end notices that the other one has another kernel: it needs no
/// other handshake, and every packet comes.
#[test]
fn a_session_goes_on() {
    for which in [0, 1] {
        let mut world = World::new(1);
        world.send(0, b"hello");
        world.pass(seconds(1));
        for n in 0..100u8 {
            world.next_kernel(which);
            world.send(0, &[n]);
            world.send(1, &[n]);
            world.pass(millis(500));
        }
        assert_eq!(world.ends[0].came.len(), 100);
        assert_eq!(world.ends[1].came.len(), 101);
        assert_eq!(world.sent(0, Kind::Initiation), [0.0]);
        assert_eq!(world.sent(1, Kind::Initiation), []);
        check_counters(&world);
    }
}

/// The key lives no longer for that, and is replaced and forgotten in time.
#[test]
fn a_key_does_not_get_younger() {
    let mut world = World::new(2);
    world.send(0, b"hello");
    let start = world.now;
    while world.now < start + seconds(125) {
        world.pass(millis(500));
        world.next_kernel(0);
        world.next_kernel(1);
        world.send(0, b"more");
    }
    let starts = world.sent(0, Kind::Initiation);
    assert_eq!(starts.len(), 2, "{starts:?}");
    assert!((120.0..122.0).contains(&starts[1]), "{starts:?}");
    for _ in 0..600 {
        world.pass(seconds(1));
        world.next_kernel(0);
    }
    assert!(world.ends[0].keys.is_empty());
    check_counters(&world);
}

/// The key that another one replaced opens what is still on its way, and the
/// next kernel does not get what seals with it.
#[test]
fn a_replaced_key_only_opens() {
    let mut world = World::new(5);
    let start = world.now;
    while world.now < start + seconds(125) {
        world.send(0, b"more");
        world.pass(millis(500));
    }
    for end in &world.ends {
        let left = end.peer.leave();
        assert!(left.current.unwrap().key.sending.is_some());
        let previous = left.previous.unwrap().key;
        assert!(previous.sending.is_none() && previous.next > 0);
    }
}

/// A kernel that starts while its handshake is under way starts another one,
/// and does not wait for the time that two have to be apart. The other end
/// finds out by itself that its handshake was lost.
#[test]
fn a_handshake_under_way_starts_anew() {
    for wait in [0, 15, 25] {
        for which in [0, 1] {
            let mut world = World::new(3);
            world.send(0, b"lost with its kernel");
            world.pass(millis(wait));
            world.next_kernel(which);
            world.send(0, b"after");
            world.pass(seconds([1, 7][which]));
            let last = world.ends[1].came.last().map(Vec::as_slice);
            assert_eq!(last, Some(&b"after"[..]), "{which} after {wait} ms");
            check_counters(&world);
        }
    }
}

/// What the last kernel took counts as taken, and so does an initiation.
#[test]
fn nothing_old_comes_in_again() {
    let mut world = World::new(4);
    for n in 0..50 {
        world.send(0, &[n]);
        world.pass(millis(100));
    }
    let old: Vec<_> = world.log.iter().map(|(_, letter)| letter.clone()).collect();
    world.next_kernel(1);
    assert_eq!(world.ends[1].came.len(), 50);
    world.ends[1].came.clear();
    old.into_iter().for_each(|letter| world.carry(letter));
    world.pass(seconds(1));
    assert!(world.ends[1].came.is_empty());
    assert_eq!(world.sent(1, Kind::Response).len(), 1);
    world.send(0, b"new");
    world.pass(seconds(1));
    assert_eq!(world.ends[1].came, [b"new"]);
}

/// An hour of talk on a bad network, on which both change their kernels again
/// and again, and some of them do not get away.
#[test]
fn kernels_change_on_a_bad_network() {
    for seed in 0..20 {
        let mut world = World::new(seed);
        let mut random = Random::new(seed);
        world.weather = Weather {
            lost: random.below(30),
            repeated: random.below(20),
            delay: millis(5),
            spread: millis(random.below(200)),
        };
        let end = world.now + seconds(3600);
        let mut changes = 0;
        while world.now < end {
            for _ in 0..random.below(60) {
                world.send(random.below(2) as usize, b"packet");
                world.pass(millis(random.below(40)));
                let which = random.below(2) as usize;
                if random.chance(5) {
                    world.next_kernel(which);
                    changes += 1;
                } else if random.chance(5) {
                    world.ends[which].gives_up();
                }
            }
            let longest = if random.chance(5) { 400_000 } else { 10_000 };
            world.pass(millis(random.below(longest)));
        }
        assert!(changes > 100, "{changes}");
        check_counters(&world);
        world.weather = Weather {
            delay: millis(5),
            ..Weather::default()
        };
        world.pass(seconds(30));
        for from in [0, 1] {
            world.next_kernel(from);
            world.send(from, b"the end");
            world.pass(seconds(7));
            assert_eq!(world.ends[1 - from].came.last().unwrap(), b"the end");
        }
    }
}
