//! How many interests each user has in all epolls.
//!
//! An interest comes and goes with a call, on every CPU at once, so the CPUs
//! count apart, and only one that has [`AHEAD`] more or fewer than it told of
//! takes the lock that all share.

use alloc::{
    boxed::Box,
    collections::BTreeMap,
    sync::{Arc, Weak},
};
use core::sync::atomic::{AtomicI64, Ordering};

use crate::{percpu, sync::IrqSpinLock};

/// How many interests a CPU counts before it tells of them.
const AHEAD: i64 = 32;

/// The users who have epolls. Held also while a CPU tells what it counted.
static USERS: IrqSpinLock<BTreeMap<u32, Weak<User>>> = IrqSpinLock::new(BTreeMap::new());

pub(super) struct User {
    uid: u32,
    told: Apart,
    /// What each CPU has yet to tell: less than [`AHEAD`] either way.
    counted: Box<[Apart]>,
}

/// A number in a cache line of its own.
#[repr(align(128))]
#[derive(Default)]
struct Apart(AtomicI64);

impl User {
    /// The user `uid`, for an epoll to hold. Its interests need no reference
    /// of their own, which would be one more number that all CPUs change.
    pub fn of(uid: u32) -> Arc<User> {
        let mut users = USERS.lock();
        if let Some(user) = users.get(&uid).and_then(Weak::upgrade) {
            return user;
        }
        let user = Arc::new(User {
            uid,
            told: Apart::default(),
            counted: percpu::all().map(|_| Apart::default()).collect(),
        });
        users.insert(uid, Arc::downgrade(&user));
        user
    }

    pub fn uid(&self) -> u32 {
        self.uid
    }

    /// Counts one interest more, unless the user has `limit`. Near that all
    /// CPUs are asked, one call at a time. A CPU that looked at the count when
    /// it was further away may still add its one.
    pub fn add(&self, limit: u64) -> bool {
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let untold = AHEAD * self.counted.len() as i64;
        if self.told.0.load(Ordering::Relaxed) + untold <= limit {
            self.count(1);
            return true;
        }
        let _users = USERS.lock();
        let counted = self.counted.iter().chain([&self.told]);
        let all: i64 = counted.map(|count| count.0.load(Ordering::Relaxed)).sum();
        let fits = all < limit;
        if fits {
            self.told.0.fetch_add(1, Ordering::Relaxed);
        }
        fits
    }

    /// Counts one interest less.
    pub fn remove(&self) {
        self.count(-1);
    }

    fn count(&self, more: i64) {
        // Two CPUs may have one number, and an interrupt may come in between.
        let own = &self.counted[percpu::this().id % self.counted.len()].0;
        let count = own.fetch_add(more, Ordering::Relaxed) + more;
        if count.abs() >= AHEAD {
            let _users = USERS.lock();
            let count = own.swap(0, Ordering::Relaxed);
            self.told.0.fetch_add(count, Ordering::Relaxed);
        }
    }
}

impl Drop for User {
    fn drop(&mut self) {
        let mut users = USERS.lock();
        // An epoll made meanwhile may have put another one there.
        if users
            .get(&self.uid)
            .is_some_and(|user| user.strong_count() == 0)
        {
            users.remove(&self.uid);
        }
    }
}
