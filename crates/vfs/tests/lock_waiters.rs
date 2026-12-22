//! Those who wait for a lock: nobody sleeps who could go on, whatever those do
//! that were called, and nobody is called for nothing.

use vfs::{Lock, LockKind, LockWaiters, Locks, Span};

const BYTES: u64 = 6;
const OWNERS: u64 = 5;

struct Random(u64);

impl Random {
    fn new(seed: u64) -> Random {
        Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    fn below(&mut self, limit: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 20) % limit
    }

    fn span(&mut self) -> Span {
        let (a, b) = (self.below(BYTES), self.below(BYTES));
        let (first, last) = (a.min(b), a.max(b));
        Span { first, last }
    }

    fn lock(&mut self) -> Lock<u64> {
        let kind = match self.below(2) {
            0 => LockKind::Shared,
            _ => LockKind::Exclusive,
        };
        Lock {
            owner: self.below(OWNERS),
            kind,
            span: self.span(),
        }
    }
}

fn exclude(a: &Lock<u64>, b: &Lock<u64>) -> bool {
    let is_exclusive = a.kind == LockKind::Exclusive || b.kind == LockKind::Exclusive;
    a.owner != b.owner && a.span.overlaps(b.span) && is_exclusive
}

/// A thread that waits.
struct Thread {
    id: u64,
    wants: Lock<u64>,
    /// Whether it was called, and has not tried since.
    called: bool,
}

#[derive(Default)]
struct File {
    held: Locks<u64>,
    waiters: LockWaiters<u64, u64>,
    threads: Vec<Thread>,
}

impl File {
    /// Takes the lock, or says whose is in the way.
    fn take(&mut self, lock: Lock<u64>, random: &mut Random) -> Result<(), u64> {
        if let Some(other) = self.held.conflict(&lock) {
            return Err(other.owner);
        }
        if self.held.lock(lock) {
            self.call(random);
        }
        Ok(())
    }

    fn call(&mut self, random: &mut Random) {
        let mut refused = Vec::new();
        let called = self.waiters.call(&self.held, |&who, _, _| {
            let may_wait = random.below(8) != 0;
            if !may_wait {
                refused.push(who);
            }
            may_wait
        });
        for id in called {
            let at = self.threads.iter().position(|thread| thread.id == id);
            let at = at.expect("one that waits");
            let wants = self.threads[at].wants;
            assert!(!self.threads[at].called, "called twice");
            if !refused.contains(&id) {
                assert_eq!(self.held.conflict(&wants), None, "called for nothing");
                let mut others = self.threads.iter().filter(|thread| thread.called);
                let is_beside_all =
                    others.all(|it| refused.contains(&it.id) || !exclude(&it.wants, &wants));
                assert!(is_beside_all, "called beside another");
            }
            self.threads[at].called = true;
        }
    }

    /// The thread in the place `at` tries again.
    fn retry(&mut self, at: usize, random: &mut Random) {
        let Thread { id, wants, .. } = self.threads[at];
        match self.take(wants, random) {
            Ok(()) => {
                let _ = self.waiters.leave(&id);
                self.threads.remove(at);
            }
            Err(behind) => {
                self.threads[at].called = false;
                if self.waiters.wait(id, wants, behind) {
                    self.call(random);
                }
            }
        }
    }

    fn give_up(&mut self, at: usize, random: &mut Random) {
        let thread = self.threads.remove(at);
        let was_called = self.waiters.leave(&thread.id);
        assert_eq!(was_called, thread.called);
        if was_called {
            self.call(random);
        }
    }

    /// Everybody who sleeps has a lock in the way, or that of one that was
    /// called and may take it.
    fn check(&self, what: &str) {
        for thread in self.threads.iter().filter(|thread| !thread.called) {
            let mut called = self.threads.iter().filter(|thread| thread.called);
            let is_held_up = self.held.conflict(&thread.wants).is_some()
                || called.any(|other| exclude(&other.wants, &thread.wants));
            assert!(is_held_up, "{what}: {} sleeps for nothing", thread.id);
        }
    }
}

#[test]
fn nobody_sleeps_who_could_go_on() {
    for seed in 0..3000 {
        let mut random = Random::new(seed);
        let mut file = File::default();
        for id in 0..150 {
            let at = random.below(file.threads.len().max(1) as u64) as usize;
            let is_any = !file.threads.is_empty();
            match random.below(8) {
                0..=2 => {
                    let wants = random.lock();
                    if let Err(behind) = file.take(wants, &mut random) {
                        let called = false;
                        file.threads.push(Thread { id, wants, called });
                        assert!(!file.waiters.wait(id, wants, behind));
                    }
                }
                3 | 4 => {
                    let owner = random.below(OWNERS);
                    if file.held.unlock(owner, random.span()) {
                        file.call(&mut random);
                    }
                }
                // Threads look when nobody called them, too.
                5 if is_any => file.retry(at, &mut random),
                6 if is_any => file.give_up(at, &mut random),
                _ => {
                    if let Some(at) = file.threads.iter().position(|thread| thread.called) {
                        file.retry(at, &mut random);
                    }
                }
            }
            file.check(&format!("seed {seed}, step {id}"));
        }
    }
}

/// A line of waiters for `kind` of the whole file, which owner 0 has.
fn line_of(kind: LockKind) -> (Locks<u64>, LockWaiters<u64, u64>) {
    let lock = |owner, kind| Lock {
        owner,
        kind,
        span: Span::FILE,
    };
    let mut held = Locks::default();
    let mut waiters = LockWaiters::default();
    held.lock(lock(0, LockKind::Exclusive));
    for owner in 1..=5 {
        let _ = waiters.wait(owner, lock(owner, kind), 0);
    }
    held.unlock(0, Span::FILE);
    (held, waiters)
}

#[test]
fn as_many_are_called_as_can_share_the_lock() {
    let (held, mut waiters) = line_of(LockKind::Shared);
    assert_eq!(waiters.call(&held, |_, _, _| true), [1, 2, 3, 4, 5]);
    let (held, mut waiters) = line_of(LockKind::Exclusive);
    assert_eq!(waiters.call(&held, |_, _, _| true), [1]);
    assert_eq!(waiters.call(&held, |_, _, _| true), []);
    assert!(!waiters.leave(&2) && waiters.leave(&1));
    assert_eq!(waiters.call(&held, |_, _, _| true), [3]);
}
