//! A key: its type, description, owner and permissions, and what it holds.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use abi::Errno;
use cred::{Cred, WeakUserNs};
use lock::Mutex;

use crate::Result;

/// The longest payload of a key.
pub const PAYLOAD_MAX: usize = 32767;

/// What one link in a keyring counts as in its owner's quota.
pub(crate) const LINK_BYTES: usize = 4;

/// The kinds of keys. Keyrings sort before the others.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum KeyType {
    /// Links to other keys.
    Keyring,
    /// Bytes that programs store and read back.
    User,
    /// Bytes that only the kernel reads.
    Logon,
}

impl KeyType {
    pub fn named(name: &[u8]) -> Option<KeyType> {
        let all = [KeyType::Keyring, KeyType::User, KeyType::Logon];
        all.into_iter().find(|kind| kind.name().as_bytes() == name)
    }

    pub fn name(self) -> &'static str {
        match self {
            KeyType::Keyring => "keyring",
            KeyType::User => "user",
            KeyType::Logon => "logon",
        }
    }

    pub(crate) fn readable(self) -> bool {
        self != KeyType::Logon
    }

    pub(crate) fn updatable(self) -> bool {
        self != KeyType::Keyring
    }

    /// `EINVAL` for what a key of this type cannot hold.
    pub(crate) fn takes(self, payload: &[u8]) -> Result<()> {
        let fits = match self {
            KeyType::Keyring => payload.is_empty(),
            _ => (1..=PAYLOAD_MAX).contains(&payload.len()),
        };
        fits.then_some(()).ok_or(Errno::EINVAL)
    }

    /// `EINVAL` for what a key of this type cannot be called. A `logon` key
    /// starts with the service it is for and a colon.
    pub(crate) fn takes_name(self, description: &[u8]) -> Result<()> {
        let colon = description.iter().position(|&byte| byte == b':');
        match self {
            _ if description.is_empty() => Err(Errno::EINVAL),
            KeyType::Logon if colon.unwrap_or(0) == 0 => Err(Errno::EINVAL),
            _ => Ok(()),
        }
    }
}

/// What a keyring finds a key by: it has one for each type and description.
pub(crate) type Index = (KeyType, Arc<[u8]>);

/// What a use of a key takes, as the bits of each group of its permissions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub(crate) enum Need {
    View = 0x01,
    Read = 0x02,
    Write = 0x04,
    Search = 0x08,
    Link = 0x10,
    SetAttr = 0x20,
}

/// The permissions of those that possess a key, who reach it from their own
/// keyrings, above those of its owner, its group and everyone.
pub(crate) const POSSESSOR: u32 = 24;
pub(crate) const OWNER: u32 = 16;
const GROUP: u32 = 8;
pub(crate) const ALL: u32 = 0x3f;
pub(crate) const PERMISSIONS: u32 = 0x3f3f_3f3f;

/// The keys of a user and the bytes they take, counted against the limits.
pub(crate) struct User {
    pub(crate) uid: u32,
    pub(crate) keys: AtomicU32,
    pub(crate) bytes: AtomicU32,
}

impl User {
    pub(crate) fn new(uid: u32) -> Arc<User> {
        Arc::new(User {
            uid,
            keys: AtomicU32::new(0),
            bytes: AtomicU32::new(0),
        })
    }

    pub(crate) fn take(&self, keys: usize, bytes: usize) {
        self.keys.fetch_add(keys as u32, Ordering::Relaxed);
        self.bytes.fetch_add(bytes as u32, Ordering::Relaxed);
    }

    pub(crate) fn give_back(&self, keys: usize, bytes: usize) {
        self.keys.fetch_sub(keys as u32, Ordering::Relaxed);
        self.bytes.fetch_sub(bytes as u32, Ordering::Relaxed);
    }
}

/// A key, which lives for as long as a keyring or a thread has it. The lock
/// of the [`Keys`](crate::Keys) it is one of is held for every look at its
/// body; the body has one of its own for a key that goes away outside.
pub struct Key {
    pub(crate) serial: i32,
    pub(crate) index: Index,
    /// The namespace it was made in, where its name is known if it is a
    /// keyring.
    pub(crate) ns: WeakUserNs,
    /// Counts up with each key.
    pub(crate) made: u64,
    /// The default keyring of a user, which a thread without a session
    /// keyring uses until it adds something to it.
    pub(crate) of_user: bool,
    /// Set once the key no longer counts for its owner.
    pub(crate) dissolved: bool,
    pub(crate) body: Mutex<Body>,
}

pub(crate) struct Body {
    pub(crate) user: Arc<User>,
    pub(crate) uid: u32,
    /// `u32::MAX` for none.
    pub(crate) gid: u32,
    pub(crate) perm: u32,
    /// The second it expires in.
    pub(crate) expiry: Option<i64>,
    pub(crate) revoked: Option<i64>,
    pub(crate) invalid: bool,
    /// There was nobody to make it. It stands for that until it expires, so
    /// that those who look for it do not ask again.
    pub(crate) negative: bool,
    /// Whether the keyring takes no more links.
    pub(crate) restricted: bool,
    pub(crate) payload: Vec<u8>,
    pub(crate) links: BTreeMap<Index, Arc<Key>>,
}

impl Body {
    /// The bytes it counts for besides its description.
    pub(crate) fn size(&self) -> usize {
        self.payload.len() + self.links.len() * LINK_BYTES
    }

    pub(crate) fn expired(&self, now: i64) -> bool {
        self.expiry.is_some_and(|expiry| now >= expiry)
    }

    pub(crate) fn gone(&self) -> bool {
        self.invalid || self.revoked.is_some()
    }

    /// Whether it is of no use for `delay` seconds and goes out of the
    /// keyrings.
    pub(crate) fn rotten(&self, now: i64, delay: i64) -> bool {
        let over = |since: Option<i64>| since.is_some_and(|at| now >= at.saturating_add(delay));
        self.invalid || over(self.revoked) || over(self.expiry)
    }

    /// Takes everything out of it, and returns the keys for the caller to
    /// drop once nothing is locked.
    pub(crate) fn empty(&mut self) -> BTreeMap<Index, Arc<Key>> {
        self.user.give_back(0, self.size());
        random::wipe(&mut self.payload);
        self.payload = Vec::new();
        core::mem::take(&mut self.links)
    }
}

impl Key {
    pub fn serial(&self) -> i32 {
        self.serial
    }

    pub(crate) fn kind(&self) -> KeyType {
        self.index.0
    }

    pub(crate) fn description(&self) -> &[u8] {
        &self.index.1
    }

    /// The bytes it counts for as it is made.
    pub(crate) fn name_size(&self) -> usize {
        self.index.1.len() + 1
    }

    /// `EKEYREVOKED`, `EKEYEXPIRED` or `ENOKEY` for a key that is no use.
    pub(crate) fn valid(&self, now: i64) -> Result<()> {
        let body = self.body.lock();
        match () {
            () if body.invalid => Err(Errno::ENOKEY),
            () if body.revoked.is_some() => Err(Errno::EKEYREVOKED),
            () if body.expired(now) => Err(Errno::EKEYEXPIRED),
            () => Ok(()),
        }
    }

    /// `EACCES` unless who has `cred` may use the key so. Possessing it
    /// adds to what its owner, its group or everyone may.
    pub(crate) fn permits(&self, cred: &Cred, possessed: bool, need: Need) -> Result<()> {
        let body = self.body.lock();
        let grouped = body.gid != u32::MAX && body.perm & (ALL << GROUP) != 0;
        let mut allowed = match () {
            () if body.uid == cred.fsuid => body.perm >> OWNER,
            () if grouped && (body.gid == cred.fsgid || cred.groups.contains(&body.gid)) => {
                body.perm >> GROUP
            }
            () => body.perm,
        };
        if possessed {
            allowed |= body.perm >> POSSESSOR;
        }
        match allowed & need as u32 {
            0 => Err(Errno::EACCES),
            _ => Ok(()),
        }
    }
}

/// Bytes that count for a user until this is dropped.
pub(crate) struct Room {
    user: Arc<User>,
    bytes: usize,
}

impl Room {
    pub(crate) fn new(user: Arc<User>, bytes: usize) -> Room {
        user.take(0, bytes);
        Room { user, bytes }
    }
}

impl Drop for Room {
    fn drop(&mut self) {
        self.user.give_back(0, self.bytes);
    }
}

impl Drop for Key {
    /// Gives back what it counted for. Keyrings nest without a limit, so
    /// those that go with it do so one after the other.
    fn drop(&mut self) {
        let mut left: Vec<Arc<Key>> = self.dissolve();
        while let Some(key) = left.pop() {
            if let Some(mut key) = Arc::into_inner(key) {
                left.extend(key.dissolve());
            }
        }
    }
}

impl Key {
    /// Empties a key that nothing has any more. It counts for nobody
    /// afterwards.
    fn dissolve(&mut self) -> Vec<Arc<Key>> {
        let name = self.name_size();
        let body = self.body.get_mut();
        let links = body.empty();
        if !core::mem::replace(&mut self.dissolved, true) {
            body.user.give_back(1, name);
        }
        links.into_values().collect()
    }
}
