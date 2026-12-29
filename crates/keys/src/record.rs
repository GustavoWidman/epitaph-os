//! Keys on their way to another kernel, with their serial numbers, as programs
//! know them by those.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

use abi::Errno;
use cred::{UserNs, WeakUserNs};
use handover::parts::{self, KeyKind, Keyrings, Payload, ThreadKeyrings, UserKeyrings};
use handover::{sort_by_key, Bytes, Why};
use lock::Mutex;
use random::{copy_long_key, Secret};

use crate::desk::put;
use crate::held::Held;
use crate::key::{Body, Key, KeyType, User};
use crate::{Keys, OfUser, Result, State};

/// The keyrings that threads take along.
pub struct Leaving(Vec<ThreadKeyrings>);

impl Leaving {
    /// One with room for as many as `threads`.
    pub fn of(threads: usize) -> Result<Self> {
        let mut all = Vec::new();
        make_room(&mut all, threads)?;
        Ok(Self(all))
    }

    /// Adds what the thread with the id `thread` has, which takes no memory.
    /// They come in the order of their ids.
    pub fn add(&mut self, thread: i32, held: &Held) {
        // Without `..`, as whoever adds a field has to see to it here.
        let Held {
            thread: own,
            process,
            session,
            default,
        } = held;
        if held.is_empty() && *default == 0 {
            return;
        }
        let number = |ring: &Option<Arc<Key>>| ring.as_ref().map_or(0, |ring| ring.serial);
        self.0.push(ThreadKeyrings {
            thread,
            own: number(own),
            process: number(process),
            session: number(session),
            default: *default,
        });
    }
}

/// Has `list`, which is empty, take `count`.
fn make_room<T>(list: &mut Vec<T>, count: usize) -> Result<()> {
    list.try_reserve_exact(count).map_err(|_| Errno::ENOMEM)
}

/// The keyrings that threads have again, by their ids.
#[derive(Default)]
pub struct Arrived(BTreeMap<i32, Held>);

impl Arrived {
    /// Those of the thread with the id `thread`, once.
    pub fn take(&mut self, thread: i32) -> Held {
        self.0.remove(&thread).unwrap_or_default()
    }
}

impl Keys {
    /// Every key that somebody has, by serial number, and which of them
    /// `threads` and the users of each namespace have, of which `number_of` gives
    /// the number. A namespace that is gone has no users. Keys that only those
    /// had are there still, and go as they arrive.
    pub fn leave(
        &self,
        threads: Leaving,
        number_of: &mut impl FnMut(&UserNs) -> Result<u32>,
    ) -> Result<(Vec<Arc<Key>>, Vec<Keyrings>)> {
        let Leaving(threads) = threads;
        let (mut keys, mut users) = (Vec::new(), Vec::new());
        // Nobody asks for memory with the lock held.
        let state = loop {
            let state = self.state.lock();
            let count = state.by_serial.len();
            let has = state.of_users.len();
            if keys.capacity() >= count && users.capacity() >= has {
                break state;
            }
            drop(state);
            make_room(&mut keys, count)?;
            make_room(&mut users, has)?;
        };
        keys.extend(state.keys());
        for ((_, user), of) in &state.of_users {
            // Without `..`, as whoever adds a field has to see to it here.
            let OfUser {
                ns,
                user: own,
                session,
            } = of;
            users.push((ns.clone(), *user, own.serial, session.serial));
        }
        drop(state);
        let mut keyrings = Vec::new();
        make_room(&mut keyrings, users.len())?;
        for (ns, user, own, session) in users {
            if let Some(ns) = ns.upgrade() {
                keyrings.push(UserKeyrings {
                    namespace: number_of(&ns)?,
                    user,
                    own,
                    session,
                });
            }
        }
        sort_by_key(&mut keyrings, |own| (own.namespace, own.user));
        let mut all = Vec::new();
        make_room(&mut all, keyrings.len() + threads.len())?;
        all.extend(keyrings.into_iter().map(Keyrings::OfUser));
        all.extend(threads.into_iter().map(Keyrings::OfThread));
        Ok((keys, all))
    }

    /// Makes `keys` again and hands them to who has `keyrings`. That may be more
    /// than the limits allow, as those keep nobody from what they have. There is
    /// no key yet, and the record that they are from has been checked. A key
    /// that nobody has goes at the end. `namespace` finds the one of a number.
    pub fn arrive(
        &self,
        keys: &[parts::Key],
        keyrings: &[Keyrings],
        namespace: impl Fn(u32) -> core::result::Result<UserNs, Why>,
    ) -> core::result::Result<Arrived, Why> {
        // It outlives the lock, as those that go take a while.
        let mut all = BTreeMap::new();
        let mut state = self.state.lock();
        for left in keys {
            let key = made(left, &namespace, &mut state)?;
            state.made = state.made.max(left.made);
            state.by_serial.insert(left.serial, Arc::downgrade(&key));
            all.insert(left.serial, key);
        }
        let find = |serial: i32| {
            let key = all.get(&serial).cloned();
            key.ok_or(Why::Value("no such key"))
        };
        for left in keys {
            let ring = find(left.serial)?;
            for &link in &left.links {
                put(&ring, &find(link)?);
            }
        }
        let own = |serial: i32| (serial != 0).then(|| find(serial)).transpose();
        let mut threads = BTreeMap::new();
        for left in keyrings {
            match left {
                Keyrings::OfUser(left) => {
                    let ns = namespace(left.namespace)?;
                    let of = OfUser {
                        ns: ns.downgrade(),
                        user: find(left.own)?,
                        session: find(left.session)?,
                    };
                    let name = (ns.inode(), left.user);
                    state.of_users.insert(name, of);
                }
                Keyrings::OfThread(left) => {
                    let held = Held {
                        thread: own(left.own)?,
                        process: own(left.process)?,
                        session: own(left.session)?,
                        default: left.default,
                    };
                    threads.insert(left.thread, held);
                }
            }
        }
        Ok(Arrived(threads))
    }
}

impl Key {
    /// What another kernel makes it again from. `number_of` gives the number of
    /// its namespace.
    pub fn recorded(
        &self,
        number_of: &mut impl FnMut(&UserNs) -> Result<u32>,
    ) -> Result<parts::Key> {
        // Without `..`, as whoever adds a field has to see to it here.
        let Key {
            serial,
            index: (kind, description),
            ns,
            made,
            of_user,
            // It is not, as somebody has it.
            dissolved: _,
            body,
        } = self;
        let namespace = ns.upgrade().map(|ns| number_of(&ns)).transpose()?;
        let mut name = Vec::new();
        make_room(&mut name, description.len())?;
        name.extend_from_slice(description);
        let (mut copy, mut within) = (Payload::default(), Vec::new());
        // Nobody asks for memory with the lock held.
        let body = loop {
            let body = body.lock();
            let (len, count) = (body.payload.len(), body.links.len());
            if copy.0.capacity() >= len && within.capacity() >= count {
                break body;
            }
            drop(body);
            make_room(&mut copy.0, len)?;
            make_room(&mut within, count)?;
        };
        let Body {
            user: counts_for,
            uid,
            gid,
            perm,
            expiry,
            revoked,
            invalid,
            negative,
            restricted,
            payload,
            links,
        } = &*body;
        copy.0.resize(payload.len(), 0);
        copy_long_key(&mut copy.0, payload);
        within.extend(links.values().map(|key| key.serial));
        Ok(parts::Key {
            serial: *serial,
            kind: match kind {
                KeyType::Keyring => KeyKind::Keyring,
                KeyType::User => KeyKind::User,
                KeyType::Logon => KeyKind::Logon,
            },
            description: Bytes(name),
            namespace,
            is_of_user: *of_user,
            made: *made,
            counts_for: counts_for.uid,
            user: *uid,
            group: *gid,
            permissions: *perm,
            expires: *expiry,
            revoked: *revoked,
            is_invalid: *invalid,
            is_negative: *negative,
            payload: copy,
            is_restricted: *restricted,
            links: within,
        })
    }
}

/// A copy of `bytes` that is wiped when it goes, from the first of them on.
fn secret(bytes: &[u8]) -> core::result::Result<Secret, Why> {
    let mut room = Vec::new();
    room.try_reserve_exact(bytes.len())
        .map_err(|_| Why::NoMemory)?;
    room.resize(bytes.len(), 0);
    let mut copy = Secret::new(room);
    copy_long_key(&mut copy, bytes);
    Ok(copy)
}

/// The key `left`, with nothing in it yet if it is a keyring.
fn made(
    left: &parts::Key,
    namespace: impl Fn(u32) -> core::result::Result<UserNs, Why>,
    state: &mut State,
) -> core::result::Result<Arc<Key>, Why> {
    // Without `..`, as whoever adds a field has to see to it here.
    let parts::Key {
        serial,
        kind,
        description,
        namespace: within,
        is_of_user,
        made,
        counts_for,
        user,
        group,
        permissions,
        expires,
        revoked,
        is_invalid,
        is_negative,
        payload,
        is_restricted,
        links: _,
    } = left;
    let kind = match kind {
        KeyKind::Keyring => KeyType::Keyring,
        KeyKind::User => KeyType::User,
        KeyKind::Logon => KeyType::Logon,
    };
    let counts_for: Arc<User> = state.user(*counts_for);
    let key = Key {
        serial: *serial,
        index: (kind, Arc::from(&description.0[..])),
        ns: match within {
            Some(number) => namespace(*number)?.downgrade(),
            None => WeakUserNs::GONE,
        },
        made: *made,
        of_user: *is_of_user,
        dissolved: false,
        body: Mutex::new(Body {
            user: counts_for.clone(),
            uid: *user,
            gid: *group,
            perm: *permissions,
            expiry: *expires,
            revoked: *revoked,
            invalid: *is_invalid,
            negative: *is_negative,
            restricted: *is_restricted,
            payload: secret(&payload.0)?,
            links: BTreeMap::new(),
        }),
    };
    counts_for.take(1, key.name_size() + payload.0.len());
    Ok(Arc::new(key))
}
