//! Whose interfaces share what: the threads, the memory for packets that
//! wait, and the number of sources of handshakes that are known. Each user
//! has a part of it that others cannot take, however many interfaces they
//! make.

use alloc::{collections::BTreeMap, sync::Arc};
use core::{
    net::IpAddr,
    sync::atomic::{AtomicUsize, Ordering},
};

use cred::UserNs;
use net::Instant;
use spin::Once;
use wireguard::{limit::Limiter, share};

use super::workers::Turn;
use crate::{
    mm,
    sync::{get_or_make, IrqSpinLock, Mutex},
};

/// The most memory that waiting packets take, which is also held to a part of
/// the machine's. One user alone gets half of it.
const MOST: usize = 128 << 20;
const PART: usize = 8;
/// What a packet that waits takes besides its bytes, about.
const AROUND: usize = 512;

/// What the packets of all users take.
static TAKEN: AtomicUsize = AtomicUsize::new(0);

fn most() -> usize {
    static LIMIT: Once<usize> = Once::new();
    *get_or_make(&LIMIT, || MOST.min(mm::stats().total_bytes as usize / PART))
}

/// One that is held to a share of its own.
pub struct User {
    /// Its number among the users.
    pub id: u64,
    /// Its turn at the threads.
    pub turn: Turn,
    taken: AtomicUsize,
    sources: Mutex<Limiter>,
}

static USERS: IrqSpinLock<BTreeMap<u64, Arc<User>>> = IrqSpinLock::new(BTreeMap::new());

/// The number of who is behind what belongs to `owner`: zero for the machine
/// itself. All user namespaces that somebody makes are one user, as are those
/// inside them. But each that root makes is one of its own, as they are for
/// others: containers.
fn number(owner: &UserNs) -> u64 {
    const NAMESPACE: u64 = 1 << 63;
    let mut at = owner;
    while let Some(parent) = at.parent() {
        if parent.is_initial() {
            return match at.owner() {
                0 => NAMESPACE | at.inode(),
                id => id.into(),
            };
        }
        at = parent;
    }
    0
}

impl User {
    /// The user behind what belongs to `owner`.
    pub fn behind(owner: &UserNs) -> Arc<User> {
        let id = number(owner);
        let mut users = USERS.lock();
        // Nobody has those any more, and nothing is left to forget of them.
        let is_used = |user: &Arc<User>| {
            let sources = user.sources.try_lock();
            Arc::strong_count(user) > 1 || sources.is_none_or(|sources| !sources.is_empty())
        };
        users.retain(|other, user| *other == id || is_used(user));
        let new = || {
            Arc::new(User {
                id,
                turn: Turn::default(),
                taken: AtomicUsize::new(0),
                sources: Mutex::new(Limiter::new()),
            })
        };
        users.entry(id).or_insert_with(new).clone()
    }

    /// The first user whose number is `id` or higher.
    pub fn from(id: u64) -> Option<Arc<User>> {
        let users = USERS.lock();
        let next = users.range(id..).next();
        next.map(|(_, user)| user.clone())
    }

    /// Takes the memory for a packet of `bytes`, if the user may have as much.
    pub fn charge(self: &Arc<User>, bytes: usize) -> Option<Charge> {
        let bytes = bytes + AROUND;
        let (taken, own) = (&TAKEN, &self.taken);
        let may_have = share::may_have(
            most(),
            taken.load(Ordering::Relaxed),
            own.load(Ordering::Relaxed),
            bytes,
        );
        may_have.then(|| {
            taken.fetch_add(bytes, Ordering::Relaxed);
            own.fetch_add(bytes, Ordering::Relaxed);
            Charge {
                user: self.clone(),
                bytes,
            }
        })
    }

    /// Whether `source` in the network namespace `network` may have one more
    /// message looked at.
    pub fn allow(&self, network: u64, source: IpAddr, now: Instant) -> bool {
        self.sources.lock().allow(network, source, now)
    }

    /// Forgets those of `count` sources that sent nothing for some time.
    /// Returns whether any are left, when it went through all.
    pub fn forget_sources(&self, now: Instant, count: usize) -> Option<bool> {
        let mut sources = self.sources.lock();
        sources.sweep(now, count).then(|| !sources.is_empty())
    }
}

/// Memory of a packet that waits, given back when this is dropped.
pub struct Charge {
    user: Arc<User>,
    bytes: usize,
}

impl Drop for Charge {
    fn drop(&mut self) {
        TAKEN.fetch_sub(self.bytes, Ordering::Relaxed);
        self.user.taken.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}
