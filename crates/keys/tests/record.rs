//! Keys that go on under another kernel: whatever a thread asks of them, it
//! gets the same answer as if there had been no other.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::ptr::null_mut;
use std::sync::atomic::Ordering;

use abi::Errno;
use cred::{record as namespaces, Cred, IdKind, UserNs};
use handover::parts::{Key, Keyrings, INITIAL};
use handover::Why;
use keys::record::Leaving;
use keys::{Held, Keys};
use random::Secret;

const USERS: [u32; 4] = [0, 1000, 1000, 1001];
const STEPS: usize = 2000;

thread_local! {
    static STATE: Cell<u64> = const { Cell::new(0) };
    static SERIAL: Cell<u32> = const { Cell::new(0) };
    /// How many more blocks of memory this thread gets.
    static LEFT: Cell<usize> = const { Cell::new(usize::MAX) };
}

struct Short;

// SAFETY: every block comes from the system's allocator and goes back there.
unsafe impl GlobalAlloc for Short {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let Some(left) = LEFT.get().checked_sub(1) else {
            return null_mut();
        };
        if LEFT.get() != usize::MAX {
            LEFT.set(left);
        }
        // SAFETY: as the caller's.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        // SAFETY: as the caller's.
        unsafe { System.dealloc(block, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Short = Short;

fn below(end: u64) -> u64 {
    let next = STATE.get().wrapping_add(0x9e37_79b9_7f4a_7c15);
    STATE.set(next);
    let mixed = (next ^ (next >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    let mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    (mixed ^ (mixed >> 31)) % end
}

/// Few numbers, so that some are of a key.
fn serial() -> u32 {
    SERIAL.set(SERIAL.get() + 2);
    SERIAL.get() + 100
}

/// A thread of each of [`USERS`], and one that is root of a namespace of its own.
struct World {
    keys: Box<Keys>,
    threads: Vec<(Cred, Held)>,
}

impl World {
    fn new() -> World {
        let cred = |&uid: &u32| match uid {
            0 => Cred::root(),
            uid => Cred::user(uid, uid),
        };
        let keys: Box<Keys> = Box::default();
        // When keys that expired are cleared away is up to each kernel.
        keys.limits.delay.store(u32::MAX, Ordering::Relaxed);
        let inside = Cred::user(1000, 1000).enter_new_user_ns(5).unwrap();
        for kind in [IdKind::User, IdKind::Group] {
            let root = Cred::root();
            let map = inside.user_ns.set_map(kind, b"0 1000 1", &root, &root);
            map.unwrap();
        }
        let threads = USERS.iter().map(cred).chain([inside]);
        World {
            keys,
            threads: threads.map(|cred| (cred, Held::default())).collect(),
        }
    }

    /// What the record gets, whose threads have the ids from 1 on.
    fn left(&self) -> Result<(Vec<Key>, Vec<Keyrings>), Errno> {
        self.left_with(&mut namespaces::Leaving::default())
    }

    fn left_with(&self, all: &mut namespaces::Leaving) -> Result<(Vec<Key>, Vec<Keyrings>), Errno> {
        let number_of = &mut |ns: &UserNs| all.number_of(ns);
        let mut leaving = Leaving::of(self.threads.len())?;
        for (tid, (_, held)) in (1..).zip(&self.threads) {
            leaving.add(tid, held);
        }
        let (keys, keyrings) = self.keys.leave(leaving, number_of)?;
        let mut recorded = Vec::new();
        let room = recorded.try_reserve_exact(keys.len());
        room.map_err(|_| Errno::ENOMEM)?;
        for key in keys {
            recorded.push(key.recorded(number_of)?);
        }
        Ok((recorded, keyrings))
    }

    /// The same under another kernel.
    fn go_on(&self) -> World {
        let mut all = namespaces::Leaving::default();
        let creds = self.threads.iter().map(|(cred, _)| {
            let number = all.number_of(&cred.user_ns).unwrap();
            (cred.clone(), number)
        });
        let creds: Vec<(Cred, u32)> = creds.collect();
        let (keys, keyrings) = self.left_with(&mut all).unwrap();
        let there = namespaces::Arrived::of(&all.record().unwrap()).unwrap();
        let next = World::new();
        let arrived = next.keys.arrive(&keys, &keyrings, |at| there.get(at));
        let mut arrived = arrived.unwrap();
        let threads = (1..).zip(creds).map(|(tid, (mut cred, number))| {
            cred.user_ns = there.get(number).unwrap();
            (cred, arrived.take(tid))
        });
        World {
            threads: threads.collect(),
            keys: next.keys,
        }
    }

    /// What `thread` gets for `step` at the second `now`.
    fn step(&mut self, thread: usize, now: i64, step: &Step) -> Result<Vec<u8>, Errno> {
        let (cred, held) = &mut self.threads[thread];
        let mut desk = self.keys.enter(cred, held, now, serial);
        let number = |id: i32| id.to_ne_bytes().to_vec();
        let none = |()| Vec::new();
        let Step {
            what,
            ids: [a, b, c],
            name,
            kind,
            count,
        } = step;
        let (a, b, c) = (*a, *b, *c);
        let payload = match *kind {
            "keyring" => Secret::default(),
            _ => Secret::new(vec![*count as u8; *count as usize]),
        };
        match what {
            0..4 => desk
                .add(kind.as_bytes(), Some(name.as_bytes()), payload, a)
                .map(number),
            4 => desk.link_to(a, b).map(none),
            5 => desk.unlink_from(a, b).map(none),
            6 => desk.move_to(a, b, c, count & 1).map(none),
            7 => desk
                .join((count & 1 == 0).then_some(name.as_bytes()))
                .map(number),
            8 => desk.revoke(a).map(none),
            9 => desk.invalidate(a).map(none),
            10 => desk.clear(a).map(none),
            11 => desk.set_timeout(a, *count).map(none),
            12 => desk
                .set_permissions(a, 0x3f3f_0000 | count & 0x3f3f)
                .map(none),
            13 => desk
                .chown(a, Some(USERS[*count as usize % 4]), None)
                .map(none),
            14 => desk.restrict(a, None).map(none),
            15 => desk
                .request(kind.as_bytes(), name.as_bytes(), None, count & 1 == 0)
                .map(number),
            16 => desk.set_default(b.unsigned_abs() as i32 % 8).map(number),
            17 => desk.read(a).map(|(_, data)| data.to_vec()),
            18 => desk
                .search_in(a, kind.as_bytes(), name.as_bytes(), None)
                .map(number),
            _ => desk.describe(a),
        }
    }

    /// Everything that a thread sees, and the quotas.
    fn seen(&mut self, now: i64) -> String {
        let mut seen = String::new();
        for (cred, held) in &mut self.threads {
            let mut desk = self.keys.enter(cred, held, now, serial);
            desk.table(&mut seen);
        }
        self.keys.users(&UserNs::INITIAL, &mut seen);
        seen
    }
}

struct Step {
    what: u64,
    ids: [i32; 3],
    name: String,
    kind: &'static str,
    count: u32,
}

impl Step {
    fn any() -> Step {
        // One of the thread's own keyrings, or a number that may be a key's.
        let id = || match below(2) {
            0 => -1 - below(5) as i32,
            _ => 100 + 2 * below(1 + u64::from(SERIAL.get()) / 2) as i32,
        };
        Step {
            what: below(20),
            ids: [id(), id(), id()],
            name: format!("a:{}", below(12)),
            kind: ["keyring", "user", "user", "logon"][below(4) as usize],
            count: 1 + below(300) as u32,
        }
    }
}

#[test]
fn no_thread_sees_a_difference() {
    let mut most = 0;
    for seed in 0..20 {
        STATE.set(seed);
        SERIAL.set(0);
        let mut one = World::new();
        let mut other = World::new();
        let mut now = 1000;
        for at in 0..STEPS {
            if below(50) == 0 {
                other = other.go_on();
                most = most.max(other.left().unwrap().0.len());
            }
            now += below(3) as i64;
            let thread = below(one.threads.len() as u64) as usize;
            let step = Step::any();
            let before = SERIAL.get();
            let wanted = one.step(thread, now, &step);
            let after = SERIAL.replace(before);
            assert_eq!(
                other.step(thread, now, &step),
                wanted,
                "seed {seed}, step {at}"
            );
            assert_eq!(SERIAL.get(), after);
            assert_eq!(other.seen(now), one.seen(now), "seed {seed}, step {at}");
        }
    }
    assert!(most > 20, "{most} keys at most");
}

fn only_the_first(number: u32) -> Result<UserNs, Why> {
    assert_eq!(number, INITIAL);
    Ok(UserNs::INITIAL)
}

/// A lower limit does not take keys away, and only keeps new ones out.
#[test]
fn keys_past_the_quota_go_on() {
    let mut old = World::new();
    let step = |name: &str| Step {
        what: 0,
        ids: [-3; 3],
        name: name.into(),
        kind: "user",
        count: 9,
    };
    for name in ["a", "b", "c"] {
        old.step(1, 1000, &step(name)).unwrap();
    }
    let (keys, keyrings) = old.left().unwrap();
    let mut new = World::new();
    new.keys.limits.keys.store(1, Ordering::Relaxed);
    let arrived = new.keys.arrive(&keys, &keyrings, only_the_first);
    new.threads[1].1 = arrived.unwrap().take(2);
    assert_eq!(new.seen(1000), old.seen(1000).replace("/200 ", "/1 "));
    assert_eq!(new.step(1, 1000, &step("d")), Err(Errno::EDQUOT));
}

/// Nobody finds a keyring of a user namespace that is gone by its name.
#[test]
fn a_namespace_that_is_gone_has_no_names() {
    let mut old = World::new();
    let step = |thread_joins: &str| Step {
        what: 7,
        ids: [0; 3],
        name: thread_joins.into(),
        kind: "user",
        count: 2,
    };
    let ring = old.step(0, 1000, &step("work")).unwrap();
    let (mut keys, keyrings) = old.left().unwrap();
    assert!(matches!(&keyrings[..], [Keyrings::OfThread(own)] if own.thread == 1));
    assert_eq!(keys[0].namespace, Some(INITIAL));
    // Who joins it by its name has to be allowed to search it.
    keys[0].permissions |= 0x0008_0000;
    let join = |keys: &[handover::parts::Key]| {
        let mut new = World::new();
        let _held = new.keys.arrive(keys, &keyrings, only_the_first).unwrap();
        new.step(0, 1000, &step("work")).unwrap()
    };
    assert_eq!(join(&keys), ring);
    keys[0].namespace = None;
    assert_ne!(join(&keys), ring);
}

/// Nor does anybody have what its users had there, and it counts for nobody.
#[test]
fn a_namespace_that_is_gone_has_no_keys() {
    let mut old = World::new();
    let before = old.seen(1000);
    let inside = old.threads[1].0.enter_new_user_ns(6).unwrap();
    old.threads.push((inside, Held::default()));
    let step = Step {
        what: 0,
        ids: [-4; 3],
        name: "a".into(),
        kind: "user",
        count: 9,
    };
    old.step(old.threads.len() - 1, 1000, &step).unwrap();
    old.threads.pop();
    // Its keyrings go the next time that somebody looks for such.
    assert_eq!(old.left().unwrap().0.len(), 3);
    assert_eq!(old.go_on().seen(1000), before);
}

/// Every request for memory fails once, and each one after it. Whoever makes one
/// that cannot fail ends the test.
#[test]
fn no_memory_is_an_error() {
    let mut old = World::new();
    let mut step = Step {
        what: 0,
        ids: [-3; 3],
        name: "a:b".into(),
        kind: "logon",
        count: 300,
    };
    old.step(1, 1000, &step).unwrap();
    step.ids = [-4; 3];
    old.step(2, 1000, &step).unwrap();
    old.step(4, 1000, &step).unwrap();
    let whole = old.left().unwrap();
    assert!(!whole.0.is_empty() && whole.1.len() > 2);
    for granted in 0.. {
        LEFT.set(granted);
        let left = old.left();
        LEFT.set(usize::MAX);
        match left {
            Ok(left) => {
                assert!(left == whole);
                // The lists, and one or two for each key.
                assert!(granted > 4 + whole.0.len(), "only {granted} requests");
                break;
            }
            Err(err) => assert_eq!(err, Errno::ENOMEM),
        }
    }
}

/// A session that goes on is found by its name, but only in its namespace.
#[test]
fn a_namespace_keeps_the_names_in_it() {
    let mut old = World::new();
    let step = |what: u64, id: i32| Step {
        what,
        ids: [id; 3],
        name: "work".into(),
        kind: "keyring",
        count: 0,
    };
    let ring = old.step(4, 1000, &step(7, 0)).unwrap();
    // Who joins it by its name has to be allowed to search it.
    old.step(4, 1000, &step(12, -3)).unwrap();
    let mut new = old.go_on();
    let inside = new.threads[4].0.clone();
    new.threads.push((inside, Held::default()));
    assert_eq!(new.step(5, 1000, &step(7, 0)).unwrap(), ring);
    assert_ne!(new.step(1, 1000, &step(7, 0)).unwrap(), ring);
}
