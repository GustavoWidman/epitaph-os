//! Keys on their way to another kernel, with their serial numbers, as programs
//! know them by those.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

use abi::Errno;
use cred::{UserNs, WeakUserNs};
use handover::parts::{self, KeyKind, Keyrings, Payload, ThreadKeyrings, UserKeyrings};
use handover::{Bytes, Why};
use lock::Mutex;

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
    /// `threads` and the users of the first namespace have. Another one has no
    /// users any more. Keys that only those had are there still, and go as they
    /// arrive.
    pub fn leave(&self, threads: Leaving) -> Result<(Vec<Arc<Key>>, Vec<Keyrings>)> {
        let Leaving(threads) = threads;
        let (mut keys, mut keyrings) = (Vec::new(), Vec::new());
        // Nobody asks for memory with the lock held.
        let state = loop {
            let state = self.state.lock();
            let count = state.by_serial.len();
            let has = state.of_users.len() + threads.len();
            if keys.capacity() >= count && keyrings.capacity() >= has {
                break state;
            }
            drop(state);
            make_room(&mut keys, count)?;
            make_room(&mut keyrings, has)?;
        };
        keys.extend(state.keys());
        for ((_, user), of) in &state.of_users {
            // Without `..`, as whoever adds a field has to see to it here.
            let OfUser {
                ns,
                user: own,
                session,
            } = of;
            if ns.is(&UserNs::INITIAL) {
                keyrings.push(Keyrings::OfUser(UserKeyrings {
                    user: *user,
                    own: own.serial,
                    session: session.serial,
                }));
            }
        }
        drop(state);
        keyrings.extend(threads.into_iter().map(Keyrings::OfThread));
        Ok((keys, keyrings))
    }

    /// Makes `keys` again and hands them to who has `keyrings`. That may be more
    /// than the limits allow, as those keep nobody from what they have. There is
    /// no key yet, and the record that they are from has been checked. A key
    /// that nobody has goes at the end.
    pub fn arrive(
        &self,
        keys: &[parts::Key],
        keyrings: &[Keyrings],
    ) -> core::result::Result<Arrived, Why> {
        // It outlives the lock, as those that go take a while.
        let mut all = BTreeMap::new();
        let mut state = self.state.lock();
        for left in keys {
            let key = made(left, &mut state)?;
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
                    let of = OfUser {
                        ns: UserNs::INITIAL.downgrade(),
                        user: find(left.own)?,
                        session: find(left.session)?,
                    };
                    let name = (UserNs::INITIAL.inode(), left.user);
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
    /// What another kernel makes it again from.
    pub fn recorded(&self) -> Result<parts::Key> {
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
        let mut name = Vec::new();
        make_room(&mut name, description.len())?;
        name.extend_from_slice(description);
        let (mut bytes, mut within) = (Vec::new(), Vec::new());
        // Nobody asks for memory with the lock held.
        let body = loop {
            let body = body.lock();
            let (len, count) = (body.payload.len(), body.links.len());
            if bytes.capacity() >= len && within.capacity() >= count {
                break body;
            }
            drop(body);
            make_room(&mut bytes, len)?;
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
        bytes.extend_from_slice(payload);
        within.extend(links.values().map(|key| key.serial));
        Ok(parts::Key {
            serial: *serial,
            kind: match kind {
                KeyType::Keyring => KeyKind::Keyring,
                KeyType::User => KeyKind::User,
                KeyType::Logon => KeyKind::Logon,
            },
            description: Bytes(name),
            is_of_first: ns.is(&UserNs::INITIAL),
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
            payload: Payload(bytes),
            is_restricted: *restricted,
            links: within,
        })
    }
}

/// The key `left`, with nothing in it yet if it is a keyring.
fn made(left: &parts::Key, state: &mut State) -> core::result::Result<Arc<Key>, Why> {
    // Without `..`, as whoever adds a field has to see to it here.
    let parts::Key {
        serial,
        kind,
        description,
        is_of_first,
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
        ns: match is_of_first {
            true => UserNs::INITIAL.downgrade(),
            false => WeakUserNs::GONE,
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
            payload: payload.0.clone(),
            links: BTreeMap::new(),
        }),
    };
    counts_for.take(1, key.name_size() + payload.0.len());
    Ok(Arc::new(key))
}
