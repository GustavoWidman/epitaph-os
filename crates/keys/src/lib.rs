//! Keys and keyrings, which `add_key`, `request_key` and `keyctl` work on:
//! secrets the kernel keeps for a session, a user, a process or a thread.
//!
//! A [`Key`] has a serial number, a type, a description, an owner and
//! permissions. A keyring is a key that holds others. A thread's own
//! keyrings are its [`Held`]; what they hold, directly or through keyrings
//! in them, it possesses, which gives it permissions of its own.
//!
//! One lock is for all of it. A system call takes it with [`Keys::enter`]
//! and does its work through the [`Desk`] it gets. Nothing sleeps under it
//! and nothing here reads or writes a program's memory.
//!
//! The kernel starts no program that makes a key on request, so
//! [`Desk::request`] finds the keys there are.

#![no_std]

extern crate alloc;

mod desk;
mod held;
mod key;
pub mod record;
mod search;

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicU32, Ordering};

use abi::Errno;
use cred::{Cred, UserNs, WeakUserNs};
use lock::{Mutex, MutexGuard};

pub use self::desk::Desk;
pub use self::held::Held;
use self::key::{Index, KeyType::Keyring, User};
pub use self::key::{Key, KeyType, PAYLOAD_MAX};

pub type Result<T> = core::result::Result<T, Errno>;

/// The longest description of a key, with its NUL.
pub const DESCRIPTION_MAX: usize = 4096;

/// What `KEYCTL_CAPABILITIES` says there is: itself, invalidation,
/// restricted keyrings and moves, and names of keyrings that belong to a
/// user namespace.
pub const CAPABILITIES: [u8; 2] = [0x01 | 0x20 | 0x40 | 0x80, 0x01];

/// How many seconds pass between two looks for what nobody can use.
const SWEEP_EVERY: i64 = 60;

/// Every key of the system.
pub struct Keys {
    state: Mutex<State>,
    pub limits: Limits,
}

/// The files of `/proc/sys/kernel/keys`.
pub struct Limits {
    /// How many keys a user may have, and how many bytes they may take.
    pub keys: AtomicU32,
    pub bytes: AtomicU32,
    /// The same for the first user.
    pub root_keys: AtomicU32,
    pub root_bytes: AtomicU32,
    /// For how many seconds a revoked or expired key still says so.
    pub delay: AtomicU32,
}

impl Limits {
    /// Whether `user` may have `keys` keys and `bytes` bytes more.
    fn allow(&self, user: &User, keys: usize, bytes: usize) -> bool {
        let (max_keys, max_bytes) = self.of(user.uid);
        let left = |max: u32, used: &AtomicU32| max.saturating_sub(used.load(Ordering::Relaxed));
        keys <= left(max_keys, &user.keys) as usize
            && bytes <= left(max_bytes, &user.bytes) as usize
    }

    fn of(&self, uid: u32) -> (u32, u32) {
        let (keys, bytes) = match uid {
            0 => (&self.root_keys, &self.root_bytes),
            _ => (&self.keys, &self.bytes),
        };
        (keys.load(Ordering::Relaxed), bytes.load(Ordering::Relaxed))
    }
}

struct State {
    by_serial: BTreeMap<i32, Weak<Key>>,
    users: BTreeMap<u32, Weak<User>>,
    /// The keyrings of the users of each user namespace, by the number of
    /// the namespace and the user.
    of_users: BTreeMap<(u64, u32), OfUser>,
    made: u64,
    next_sweep: i64,
    /// How many keys there may be, those gone and not cleared away with
    /// them, before the next sweep.
    sweep_at: usize,
    /// Whether no key takes a payload any more.
    is_over: bool,
}

struct OfUser {
    ns: WeakUserNs,
    user: Arc<Key>,
    session: Arc<Key>,
}

impl State {
    fn get(&self, serial: i32) -> Option<Arc<Key>> {
        self.by_serial.get(&serial)?.upgrade()
    }

    fn keys(&self) -> impl Iterator<Item = Arc<Key>> + '_ {
        self.by_serial.values().filter_map(Weak::upgrade)
    }

    fn user(&mut self, uid: u32) -> Arc<User> {
        if let Some(user) = self.users.get(&uid).and_then(Weak::upgrade) {
            return user;
        }
        let user = User::new(uid);
        self.users.insert(uid, Arc::downgrade(&user));
        user
    }

    /// Takes the keys that are no use any more out of the keyrings, and
    /// forgets those that are gone.
    fn sweep(&mut self, now: i64, delay: i64) {
        let rotten = |key: &Arc<Key>| key.body.lock().rotten(now, delay);
        for ring in self.keys().filter(|key| key.kind() == Keyring) {
            let links: Vec<(Index, Arc<Key>)> = {
                let body = ring.body.lock();
                let links = body.links.iter();
                links
                    .map(|(index, key)| (index.clone(), key.clone()))
                    .collect()
            };
            for (index, _) in links.iter().filter(|(_, key)| rotten(key)) {
                let mut body = ring.body.lock();
                body.links.remove(index);
                body.user.give_back(0, key::LINK_BYTES);
            }
        }
        self.of_users
            .retain(|_, of| of.ns.is_alive() && !rotten(&of.user) && !rotten(&of.session));
        self.by_serial.retain(|_, key| key.strong_count() != 0);
        self.users.retain(|_, user| user.strong_count() != 0);
        self.next_sweep = now.saturating_add(SWEEP_EVERY);
        self.sweep_at = 2 * self.by_serial.len() + 64;
    }
}

impl Keys {
    pub const fn new() -> Keys {
        Keys {
            state: Mutex::new(State {
                by_serial: BTreeMap::new(),
                users: BTreeMap::new(),
                of_users: BTreeMap::new(),
                made: 0,
                next_sweep: 0,
                sweep_at: 64,
                is_over: false,
            }),
            limits: Limits {
                keys: AtomicU32::new(200),
                bytes: AtomicU32::new(20_000),
                root_keys: AtomicU32::new(1_000_000),
                root_bytes: AtomicU32::new(25_000_000),
                delay: AtomicU32::new(300),
            },
        }
    }

    /// The keys for one system call at the second `now` of a thread with
    /// `cred` and the keyrings `held`. `random` gives serial numbers.
    pub fn enter<'a>(
        &'a self,
        cred: &'a Cred,
        held: &'a mut Held,
        now: i64,
        random: fn() -> u32,
    ) -> Desk<'a> {
        let mut state: MutexGuard<'a, State> = self.state.lock();
        if now >= state.next_sweep || state.by_serial.len() >= state.sweep_at {
            state.sweep(now, self.delay());
        }
        Desk {
            keys: self,
            state,
            cred,
            held,
            now,
            random,
        }
    }

    /// The keyrings a new thread of the process of one with `cred` and
    /// `held` starts with. It gets one of its own if the other has one.
    pub fn for_thread(&self, cred: &Cred, held: &Held, now: i64, random: fn() -> u32) -> Held {
        let mut new = Held {
            process: held.process.clone(),
            ..held.for_process()
        };
        if held.thread.is_some() {
            // Past the quota, so that this does not fail.
            let _ = self.enter(cred, &mut new, now, random).own_thread();
        }
        new
    }

    /// Wipes every payload where it is, for the end of the kernel. The keys are
    /// there still, with zeroes in them, and take no other payload.
    pub fn forget(&self) {
        let mut state = self.state.lock();
        state.is_over = true;
        for key in state.keys() {
            random::wipe(&mut key.body.lock().payload);
        }
    }

    fn delay(&self) -> i64 {
        self.limits.delay.load(Ordering::Relaxed).into()
    }

    /// `/proc/key-users` for a reader in `ns`: the keys of each user with a
    /// name there, and how much of their quota these take.
    pub fn users(&self, ns: &UserNs, out: &mut impl Write) {
        let state = self.state.lock();
        for user in state.users.values().filter_map(Weak::upgrade) {
            let Some(uid) = ns.local_uid(user.uid) else {
                continue;
            };
            let keys = user.keys.load(Ordering::Relaxed);
            let bytes = user.bytes.load(Ordering::Relaxed);
            let (max_keys, max_bytes) = self.limits.of(user.uid);
            let _ = writeln!(
                out,
                "{uid:5}: {keys:5} {keys}/{keys} {keys}/{max_keys} {bytes}/{max_bytes}"
            );
        }
    }
}

impl Default for Keys {
    fn default() -> Keys {
        Keys::new()
    }
}
