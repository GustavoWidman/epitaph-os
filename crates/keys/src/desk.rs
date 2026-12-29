//! What the system calls do with keys.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write;

use abi::Errno;
use cred::{Capability, Cred};
use lock::{Mutex, MutexGuard};
use random::Secret;

use crate::held::Held;
use crate::key::{
    Body, Index, Key, KeyType, Need, Room, ALL, LINK_BYTES, OWNER, PERMISSIONS, POSSESSOR,
};
use crate::search::{check_nesting, possessed, Search};
use crate::{Keys, OfUser, Result, State};

const THREAD_KEYRING: i32 = -1;
const PROCESS_KEYRING: i32 = -2;
const SESSION_KEYRING: i32 = -3;
const USER_KEYRING: i32 = -4;
const USER_SESSION_KEYRING: i32 = -5;
/// `KEY_SPEC_REQKEY_AUTH_KEY` and `KEY_SPEC_REQUESTOR_KEYRING`, which only a
/// program that makes a key on request has.
const REQUEST_KEYS: [i32; 2] = [-7, -8];

/// The `KEY_REQKEY_DEFL_*`: which keyring gets keys made on request. The
/// default is the first there is of the thread's, the process's and the
/// session's.
const DEFAULT: i32 = 0;
const THREAD: i32 = 1;
const PROCESS: i32 = 2;
const SESSION: i32 = 3;
const USER: i32 = 4;
const USER_SESSION: i32 = 5;
/// That of the thread for which a program makes a key, or the default.
const REQUESTOR: i32 = 7;

/// `KEYCTL_MOVE_EXCL`: to fail where the key would take another's place.
const MOVE_EXCL: u32 = 1;

/// The permissions of a keyring that is a thread's, a process's, or a
/// session's without a name.
const OF_THREAD: u32 = ALL << POSSESSOR | (Need::View as u32) << OWNER;
const OF_SESSION: u32 = OF_THREAD | (Need::Read as u32) << OWNER;
const OF_NAMED_SESSION: u32 = OF_SESSION | (Need::Link as u32) << OWNER;
const OF_USER: u32 = (ALL & !(Need::SetAttr as u32)) << POSSESSOR | ALL << OWNER;

/// For how many seconds a key that could not be made says so.
const NEGATIVE_FOR: i64 = 60;

/// The permissions of a new key that is no keyring's of the above.
fn of_new(kind: KeyType) -> u32 {
    let mut possessor = Need::View as u32
        | Need::Search as u32
        | Need::Link as u32
        | Need::SetAttr as u32
        | Need::Write as u32;
    if kind.readable() {
        possessor |= Need::Read as u32;
    }
    possessor << POSSESSOR | (Need::View as u32) << OWNER
}

/// A key someone asked for by its number, and whether they possess it.
struct Found {
    key: Arc<Key>,
    possessed: bool,
}

/// What a look for a key by number does besides.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Missing {
    /// Makes the thread's, the process's or the session's keyring if it is
    /// asked for and not there.
    Make,
    Fail,
}

/// All keys, locked, for the system call of a thread.
pub struct Desk<'a> {
    pub(crate) keys: &'a Keys,
    pub(crate) state: MutexGuard<'a, State>,
    pub(crate) cred: &'a Cred,
    pub(crate) held: &'a mut Held,
    pub(crate) now: i64,
    pub(crate) random: fn() -> u32,
}

impl Desk<'_> {
    /// The key with the number `id`, which is of use and which the thread
    /// may use as `need` says.
    fn find(&mut self, id: i32, missing: Missing, need: Need) -> Result<Found> {
        let found = self.name(id, missing)?;
        if found.key.body.lock().negative {
            return Err(Errno::ENOKEY);
        }
        self.check(found, need)
    }

    /// [`Desk::find`] for what may be done to a key that could not be made
    /// as well.
    fn find_any(&mut self, id: i32, missing: Missing, need: Need) -> Result<Found> {
        let found = self.name(id, missing)?;
        self.check(found, need)
    }

    fn check(&self, found: Found, need: Need) -> Result<Found> {
        found.key.valid(self.now)?;
        found.key.permits(self.cred, found.possessed, need)?;
        Ok(found)
    }

    /// The key with the number `id`, whatever its state.
    fn name(&mut self, id: i32, missing: Missing) -> Result<Found> {
        let make = missing == Missing::Make;
        let held = |key| Found {
            key,
            possessed: true,
        };
        match id {
            THREAD_KEYRING if make => self.own_thread().map(held),
            THREAD_KEYRING => self.held.thread.clone().map(held).ok_or(Errno::ENOKEY),
            PROCESS_KEYRING => {
                if self.held.process.is_none() && make {
                    self.held.process = Some(self.own_ring(b"_pid", OF_THREAD, true)?);
                }
                self.held.process.clone().map(held).ok_or(Errno::ENOKEY)
            }
            SESSION_KEYRING => self.session(make).map(held),
            USER_KEYRING => self.of_user().map(|(user, _)| held(user)),
            USER_SESSION_KEYRING => self.of_user().map(|(_, session)| held(session)),
            id if REQUEST_KEYS.contains(&id) => Err(Errno::ENOKEY),
            id if id < 1 => Err(Errno::EINVAL),
            id => {
                let key = self.state.get(id).ok_or(Errno::ENOKEY)?;
                let possessed = self.possesses(&key);
                Ok(Found { key, possessed })
            }
        }
    }

    fn possesses(&self, key: &Arc<Key>) -> bool {
        let mut search = self.search(&key.index);
        search.wanted = Some(key);
        search.any_state = true;
        self.search_held(&mut search).is_ok()
    }

    fn search<'s>(&'s self, index: &'s Index) -> Search<'s> {
        Search {
            index,
            wanted: None,
            cred: self.cred,
            now: self.now,
            any_state: false,
            skips_expired: false,
            recurses: true,
            failure: Errno::EAGAIN,
            seen: BTreeMap::new(),
        }
    }

    /// The thread's keyrings: its own, its process's, and its session's or
    /// the one of its user that stands for that.
    fn own_rings(&self) -> Vec<Arc<Key>> {
        let held = &self.held;
        let session = held.session.clone().or_else(|| {
            let of = self.state.of_users.get(&self.user_name())?;
            of.ns.is(&self.cred.user_ns).then(|| of.session.clone())
        });
        let all = [held.thread.clone(), held.process.clone(), session];
        all.into_iter().flatten().collect()
    }

    /// Searches the thread's keyrings. `ENOKEY` and `EAGAIN` for a key that is not there count for more than another
    /// keyring's error.
    fn search_held(&self, search: &mut Search) -> Result<Arc<Key>> {
        let held = &self.held;
        let session = held.session.clone().or_else(|| {
            let of = self.state.of_users.get(&self.user_name())?;
            of.ns.is(&self.cred.user_ns).then(|| of.session.clone())
        });
        let (mut absent, mut other) = (None, Errno::EAGAIN);
        for ring in [&held.thread, &held.process, &session]
            .into_iter()
            .flatten()
        {
            match search.run(ring, true) {
                Ok(key) => return Ok(key),
                Err(Errno::EAGAIN) => absent = absent.or(Some(Errno::EAGAIN)),
                Err(Errno::ENOKEY) => absent = Some(Errno::ENOKEY),
                Err(err) => other = err,
            }
        }
        Err(absent.unwrap_or(other))
    }

    /// Makes a key that counts for `uid`, past the quota with `overrun`.
    fn make(&mut self, index: Index, owner: (u32, u32), perm: u32, overrun: bool) -> Result<Key> {
        index.0.takes_name(&index.1)?;
        let size = index.1.len() + 1;
        let user = self.state.user(owner.0);
        if !overrun && !self.keys.limits.allow(&user, 1, size) {
            return Err(Errno::EDQUOT);
        }
        user.take(1, size);
        self.state.made += 1;
        Ok(Key {
            serial: self.new_serial(),
            index,
            ns: self.cred.user_ns.downgrade(),
            made: self.state.made,
            of_user: false,
            dissolved: false,
            body: Mutex::new(Body {
                user,
                uid: owner.0,
                gid: owner.1,
                perm,
                expiry: None,
                revoked: None,
                invalid: false,
                negative: false,
                restricted: false,
                payload: Secret::default(),
                links: BTreeMap::new(),
            }),
        })
    }

    /// A number nobody can tell from those before it.
    fn new_serial(&self) -> i32 {
        let mut serial = ((self.random)() >> 1) as i32;
        while serial < 3 || self.state.by_serial.contains_key(&serial) {
            serial = serial.checked_add(1).unwrap_or(3);
        }
        serial
    }

    fn publish(&mut self, key: Key) -> Arc<Key> {
        let key = Arc::new(key);
        let there = Arc::downgrade(&key);
        self.state.by_serial.insert(key.serial, there);
        key
    }

    fn ring(&mut self, name: &[u8], owner: (u32, u32), perm: u32, over: bool) -> Result<Arc<Key>> {
        let index = (KeyType::Keyring, Arc::from(name));
        let ring = self.make(index, owner, perm, over)?;
        Ok(self.publish(ring))
    }

    fn own_ring(&mut self, name: &[u8], perm: u32, overrun: bool) -> Result<Arc<Key>> {
        self.ring(name, (self.cred.uid, self.cred.gid), perm, overrun)
    }

    /// The thread's keyring, which it has from here on.
    pub(crate) fn own_thread(&mut self) -> Result<Arc<Key>> {
        if let Some(ring) = &self.held.thread {
            return Ok(ring.clone());
        }
        let ring = self.own_ring(b"_tid", OF_THREAD, true)?;
        self.held.thread = Some(ring.clone());
        Ok(ring)
    }

    /// What names the thread's user among those that have keyrings.
    fn user_name(&self) -> (u64, u32) {
        (self.cred.user_ns.inode(), self.cred.uid)
    }

    /// The keyring of the thread's user and the one for sessions of theirs
    /// that have none, made at the first use.
    fn of_user(&mut self) -> Result<(Arc<Key>, Arc<Key>)> {
        let name = self.user_name();
        let ns = &self.cred.user_ns;
        let known = self.state.of_users.get(&name);
        if let Some(of) = known.filter(|of| of.ns.is(ns)) {
            for ring in [&of.user, &of.session] {
                if ring.body.lock().gone() {
                    return Err(Errno::EKEYREVOKED);
                }
            }
            return Ok((of.user.clone(), of.session.clone()));
        }
        let local = ns.local_uid(self.cred.uid).unwrap_or(u32::MAX);
        let mut ring = |name: String| -> Result<Arc<Key>> {
            let index = (KeyType::Keyring, Arc::from(name.as_bytes()));
            let mut ring = self.make(index, (self.cred.uid, u32::MAX), OF_USER, false)?;
            ring.of_user = true;
            Ok(self.publish(ring))
        };
        let user = ring(format!("_uid.{local}"))?;
        let session = ring(format!("_uid_ses.{local}"))?;
        self.link(&session, &user)?;
        let of = OfUser {
            ns: ns.downgrade(),
            user: user.clone(),
            session: session.clone(),
        };
        self.state.of_users.insert(name, of);
        Ok((user, session))
    }

    /// The session keyring. A thread without one gets its user's, and with
    /// `own`, which is for changing it, one for itself.
    fn session(&mut self, own: bool) -> Result<Arc<Key>> {
        match &self.held.session {
            Some(ring) if !(own && ring.of_user) => return Ok(ring.clone()),
            Some(_) => {}
            None => {
                let (_, of_user) = self.of_user()?;
                if !own {
                    self.held.session = Some(of_user.clone());
                    return Ok(of_user);
                }
            }
        }
        self.join(None)?;
        self.held.session.clone().ok_or(Errno::ENOKEY)
    }

    /// `KEYCTL_JOIN_SESSION_KEYRING`: gives the thread a session keyring of
    /// its own, or the one called `name` in its user namespace, made if
    /// there is none that it may search.
    pub fn join(&mut self, name: Option<&[u8]>) -> Result<i32> {
        let Some(name) = name else {
            let first = self.held.session.is_none();
            let ring = self.own_ring(b"_ses", OF_SESSION, first)?;
            let serial = ring.serial;
            self.held.session = Some(ring);
            return Ok(serial);
        };
        if name.starts_with(b".") {
            return Err(Errno::EPERM);
        }
        let ring = match self.ring_called(name) {
            Some(ring) if self.held.is_session(&ring) => return Ok(0),
            Some(ring) => ring,
            None => self.own_ring(name, OF_NAMED_SESSION, false)?,
        };
        let serial = ring.serial;
        self.held.session = Some(ring);
        Ok(serial)
    }

    fn ring_called(&self, name: &[u8]) -> Option<Arc<Key>> {
        let ns = &self.cred.user_ns;
        let called = self.state.keys().filter(|key| {
            key.kind() == KeyType::Keyring && key.description() == name && key.ns.is(ns)
        });
        let usable = called.filter(|key| {
            let known = {
                let body = key.body.lock();
                let usable = body.revoked.is_none() && !body.negative;
                usable && ns.local_uid(body.user.uid).is_some()
            };
            known && key.permits(self.cred, false, Need::Search).is_ok()
        });
        usable.min_by_key(|key| key.made)
    }

    /// Whether `ring` has room in its owner's quota for a link to `index`,
    /// and takes links at all.
    fn check_room(&self, ring: &Key, index: &Index) -> Result<()> {
        let body = ring.body.lock();
        if body.revoked.is_some() {
            return Err(Errno::EKEYREVOKED);
        }
        let grows = !body.links.contains_key(index);
        if grows && !self.keys.limits.allow(&body.user, 0, LINK_BYTES) {
            return Err(Errno::EDQUOT);
        }
        match body.restricted {
            true => Err(Errno::EPERM),
            false => Ok(()),
        }
    }

    /// Keeps the room in the quota that a link to `index` in `ring` takes,
    /// until there is one. Fails as [`Desk::check_room`] does.
    fn reserve(&self, ring: &Key, index: &Index) -> Result<Room> {
        self.check_room(ring, index)?;
        let body = ring.body.lock();
        let bytes = match body.links.contains_key(index) {
            true => 0,
            false => LINK_BYTES,
        };
        Ok(Room::new(body.user.clone(), bytes))
    }

    /// Puts `key` in `ring`, in place of one of the same type and
    /// description.
    fn link(&self, ring: &Arc<Key>, key: &Arc<Key>) -> Result<()> {
        if ring.kind() != KeyType::Keyring {
            return Err(Errno::ENOTDIR);
        }
        self.check_room(ring, &key.index)?;
        if key.kind() == KeyType::Keyring {
            check_nesting(ring, key)?;
        }
        put(ring, key);
        Ok(())
    }

    fn unlink(&self, ring: &Key, key: &Arc<Key>) -> Result<()> {
        if ring.kind() != KeyType::Keyring {
            return Err(Errno::ENOTDIR);
        }
        let taken = {
            let mut body = ring.body.lock();
            let there = body.links.get(&key.index);
            if !there.is_some_and(|there| Arc::ptr_eq(there, key)) {
                return Err(Errno::ENOENT);
            }
            body.user.give_back(0, LINK_BYTES);
            body.links.remove(&key.index)
        };
        drop(taken);
        Ok(())
    }

    /// Puts `payload` in `key`, if its owner's quota has room for it.
    fn fill(&self, key: &Key, payload: Secret) -> Result<()> {
        let mut body = key.body.lock();
        let more = payload.len().saturating_sub(body.payload.len());
        let has_room = more == 0 || self.keys.limits.allow(&body.user, 0, more);
        if self.state.is_over || !has_room {
            return Err(Errno::EDQUOT);
        }
        body.user.give_back(0, body.payload.len());
        body.user.take(0, payload.len());
        body.payload = payload;
        Ok(())
    }

    fn change(&self, key: &Key, payload: Secret) -> Result<()> {
        self.fill(key, payload)?;
        let mut body = key.body.lock();
        body.expiry = None;
        body.negative = false;
        Ok(())
    }

    /// `add_key`: makes a key in the keyring `ring`, or puts `payload` in
    /// the one there is of this type and description.
    pub fn add(
        &mut self,
        kind: &[u8],
        description: Option<&[u8]>,
        payload: Secret,
        ring: i32,
    ) -> Result<i32> {
        let ring = self.find(ring, Missing::Make, Need::Write)?;
        let kind = KeyType::named(kind).ok_or(Errno::ENODEV)?;
        if ring.key.kind() != KeyType::Keyring {
            return Err(Errno::ENOTDIR);
        }
        kind.takes(&payload)?;
        let description = description.ok_or(Errno::EINVAL)?;
        let index = (kind, Arc::from(description));
        let room = self.reserve(&ring.key, &index)?;
        let there = ring.key.body.lock().links.get(&index).cloned();
        if let Some(key) = there.filter(|key| kind.updatable() && !key.body.lock().gone()) {
            key.permits(self.cred, ring.possessed, Need::Write)?;
            self.change(&key, payload)?;
            return Ok(key.serial);
        }
        let owner = (self.cred.fsuid, self.cred.fsgid);
        let key = self.make(index, owner, of_new(kind), false)?;
        self.fill(&key, payload)?;
        let key = self.publish(key);
        drop(room);
        put(&ring.key, &key);
        Ok(key.serial)
    }

    /// `request_key`: the key of this type and description in the thread's
    /// keyrings, which goes into the keyring `to` as well. With `makes`, the
    /// caller wants one that is not there made. There is no program that
    /// would, so that fails with `ENOENT`, and a negative key in `to` says
    /// so to those who ask next.
    pub fn request(
        &mut self,
        kind: &[u8],
        description: &[u8],
        to: Option<i32>,
        makes: bool,
    ) -> Result<i32> {
        let to = match to {
            Some(to) => Some(self.find(to, Missing::Make, Need::Write)?.key),
            None => None,
        };
        let kind = KeyType::named(kind).ok_or(Errno::ENOKEY)?;
        let index = (kind, Arc::from(description));
        let mut search = self.search(&index);
        search.skips_expired = true;
        match self.search_held(&mut search) {
            Ok(key) => self.lead(&key, true, to),
            Err(Errno::EAGAIN) if makes => {
                self.refuse(index, to)?;
                Err(Errno::ENOENT)
            }
            Err(Errno::EAGAIN) => Err(Errno::ENOKEY),
            Err(err) => Err(err),
        }
    }

    /// Puts a negative key in `to`, or where the thread wants keys that are
    /// made on request.
    fn refuse(&mut self, index: Index, to: Option<Arc<Key>>) -> Result<()> {
        let to = match to {
            Some(to) => to,
            None => self.default_ring()?,
        };
        if to.kind() != KeyType::Keyring {
            return Err(Errno::ENOTDIR);
        }
        let room = self.reserve(&to, &index)?;
        let owner = (self.cred.fsuid, self.cred.fsgid);
        let perm = of_new(index.0);
        let mut key = self.make(index, owner, perm, false)?;
        let body = key.body.get_mut();
        body.negative = true;
        body.expiry = Some(self.now.saturating_add(NEGATIVE_FOR));
        let key = self.publish(key);
        drop(room);
        put(&to, &key);
        Ok(())
    }

    /// The keyring that `KEYCTL_SET_REQKEY_KEYRING` chose, or the next one
    /// that there is. `EACCES` if the thread may not add to it.
    fn default_ring(&mut self) -> Result<Arc<Key>> {
        let held = &self.held;
        let choice = held.default;
        let thread = held.thread.clone();
        let thread = thread.filter(|_| matches!(choice, DEFAULT | THREAD | REQUESTOR));
        let process = held.process.clone();
        let process = process.filter(|_| matches!(choice, DEFAULT..=PROCESS | REQUESTOR));
        let session = held.session.clone();
        let session = session.filter(|_| matches!(choice, DEFAULT..=SESSION | REQUESTOR));
        let ring = match thread.or(process).or(session) {
            Some(ring) => ring,
            None => {
                let (user, session) = self.of_user()?;
                match choice {
                    USER => user,
                    _ => session,
                }
            }
        };
        ring.permits(self.cred, true, Need::Write)?;
        Ok(ring)
    }

    /// The number of `key`, which a search found, once it is in `to`.
    fn lead(&self, key: &Arc<Key>, possessed: bool, to: Option<Arc<Key>>) -> Result<i32> {
        if let Some(to) = to {
            key.permits(self.cred, possessed, Need::Link)?;
            self.link(&to, key)?;
        }
        Ok(key.serial)
    }

    /// `KEYCTL_SEARCH`: the key of this type and description in or below the
    /// keyring `ring`.
    pub fn search_in(
        &mut self,
        ring: i32,
        kind: &[u8],
        description: &[u8],
        to: Option<i32>,
    ) -> Result<i32> {
        let ring = self.find(ring, Missing::Fail, Need::Search)?;
        let to = match to {
            Some(to) => Some(self.find(to, Missing::Make, Need::Write)?.key),
            None => None,
        };
        let kind = KeyType::named(kind).ok_or(Errno::ENOKEY)?;
        let index = (kind, Arc::from(description));
        let found = self.search(&index).run(&ring.key, ring.possessed);
        let key = found.map_err(|err| match err {
            Errno::EAGAIN => Errno::ENOKEY,
            err => err,
        })?;
        self.lead(&key, ring.possessed, to)
    }

    /// `KEYCTL_GET_KEYRING_ID`.
    pub fn id(&mut self, id: i32, make: bool) -> Result<i32> {
        let missing = match make {
            true => Missing::Make,
            false => Missing::Fail,
        };
        Ok(self.find(id, missing, Need::Search)?.key.serial)
    }

    /// `KEYCTL_UPDATE`.
    pub fn update(&mut self, id: i32, payload: Secret) -> Result<()> {
        let found = self.find(id, Missing::Fail, Need::Write)?;
        if !found.key.kind().updatable() {
            return Err(Errno::EOPNOTSUPP);
        }
        found.key.kind().takes(&payload)?;
        self.change(&found.key, payload)
    }

    /// `KEYCTL_REVOKE`: empties a key and has it fail whoever uses it.
    pub fn revoke(&mut self, id: i32) -> Result<()> {
        let found = match self.find(id, Missing::Fail, Need::Write) {
            Err(Errno::EACCES) => self.find(id, Missing::Fail, Need::SetAttr)?,
            found => found?,
        };
        let mut body = found.key.body.lock();
        let now = self.now;
        body.revoked.get_or_insert(now);
        let links = body.empty();
        drop(body);
        drop(links);
        Ok(())
    }

    /// `KEYCTL_INVALIDATE`: takes a key out of every keyring.
    pub fn invalidate(&mut self, id: i32) -> Result<()> {
        let found = self.find(id, Missing::Fail, Need::Search)?;
        found.key.body.lock().invalid = true;
        let delay = self.keys.delay();
        self.state.sweep(self.now, delay);
        Ok(())
    }

    /// `KEYCTL_CLEAR`.
    pub fn clear(&mut self, id: i32) -> Result<()> {
        let found = self.find(id, Missing::Make, Need::Write)?;
        if found.key.kind() != KeyType::Keyring {
            return Err(Errno::ENOTDIR);
        }
        let links = found.key.body.lock().empty();
        drop(links);
        Ok(())
    }

    /// `KEYCTL_LINK`.
    pub fn link_to(&mut self, id: i32, ring: i32) -> Result<()> {
        let ring = self.find(ring, Missing::Make, Need::Write)?;
        let found = self.find(id, Missing::Make, Need::Link)?;
        self.link(&ring.key, &found.key)
    }

    /// `KEYCTL_UNLINK`, for which only the keyring matters.
    pub fn unlink_from(&mut self, id: i32, ring: i32) -> Result<()> {
        let ring = self.find(ring, Missing::Fail, Need::Write)?;
        let found = self.name(id, Missing::Fail)?;
        self.unlink(&ring.key, &found.key)
    }

    /// `KEYCTL_MOVE`: out of one keyring and into another at once.
    pub fn move_to(&mut self, id: i32, from: i32, to: i32, flags: u32) -> Result<()> {
        if flags & !MOVE_EXCL != 0 {
            return Err(Errno::EINVAL);
        }
        let key = self.find(id, Missing::Make, Need::Link)?.key;
        let from = self.find(from, Missing::Fail, Need::Write)?.key;
        let to = self.find(to, Missing::Make, Need::Write)?.key;
        if Arc::ptr_eq(&from, &to) {
            return Ok(());
        }
        if [&from, &to]
            .iter()
            .any(|ring| ring.kind() != KeyType::Keyring)
        {
            return Err(Errno::ENOTDIR);
        }
        let there = |ring: &Key| ring.body.lock().links.get(&key.index).cloned();
        if !there(&from).is_some_and(|there| Arc::ptr_eq(&there, &key)) {
            return Err(Errno::ENOENT);
        }
        if flags & MOVE_EXCL != 0 && there(&to).is_some() {
            return Err(Errno::EEXIST);
        }
        self.link(&to, &key)?;
        self.unlink(&from, &key)
    }

    /// `KEYCTL_DESCRIBE`: the type, owner, group, permissions and
    /// description, with a NUL at the end.
    pub fn describe(&mut self, id: i32) -> Result<Vec<u8>> {
        let key = self.find_any(id, Missing::Fail, Need::View)?.key;
        let body = key.body.lock();
        let ns = &self.cred.user_ns;
        let (uid, gid) = (ns.shown_uid(body.uid), ns.shown_gid(body.gid));
        let kind = key.kind().name();
        let mut out = format!("{kind};{uid};{gid};{:08x};", body.perm).into_bytes();
        out.extend_from_slice(key.description());
        out.push(0);
        Ok(out)
    }

    /// `KEYCTL_READ`: the payload, or the numbers of the keys in a keyring.
    /// It takes the permission to read or to find the key from a keyring of
    /// the thread's.
    pub fn read(&mut self, id: i32) -> Result<(KeyType, Secret)> {
        let found = self.name(id, Missing::Fail).map_err(|_| Errno::ENOKEY)?;
        let key = found.key;
        if key.body.lock().negative {
            return Err(Errno::ENOKEY);
        }
        let readable = key.permits(self.cred, found.possessed, Need::Read);
        if !found.possessed {
            readable?;
        }
        if !key.kind().readable() {
            return Err(Errno::EOPNOTSUPP);
        }
        key.valid(self.now)?;
        let body = key.body.lock();
        let data = match key.kind() {
            KeyType::Keyring => {
                let serials = body.links.values().map(|key| key.serial.to_ne_bytes());
                Secret::new(serials.flatten().collect())
            }
            _ => body.payload.clone(),
        };
        Ok((key.kind(), data))
    }

    /// What a `user` or `logon` key of this description in the thread's
    /// keyrings holds, for the kernel to use: `ENOKEY` if there is none.
    /// Nothing here lets the thread see it, so it need not be allowed to
    /// read the key, only to find it.
    pub fn payload(&mut self, kind: &[u8], description: &[u8]) -> Result<Secret> {
        let kind = match KeyType::named(kind) {
            Some(kind @ (KeyType::User | KeyType::Logon)) => kind,
            _ => return Err(Errno::EINVAL),
        };
        let serial = self.request(kind.name().as_bytes(), description, None, false)?;
        let key = self.find(serial, Missing::Fail, Need::Search)?.key;
        let body = key.body.lock();
        Ok(body.payload.clone())
    }

    /// Whether the thread may change what is not its own.
    fn rules(&self) -> bool {
        self.cred.capable(Capability::SysAdmin)
    }

    /// `KEYCTL_CHOWN`: gives a key to another user, who it counts for from
    /// then on, or another group.
    pub fn chown(&mut self, id: i32, uid: Option<u32>, gid: Option<u32>) -> Result<()> {
        if uid.is_none() && gid.is_none() {
            return Ok(());
        }
        let key = self.find_any(id, Missing::Make, Need::SetAttr)?.key;
        let (old_uid, old_gid) = {
            let body = key.body.lock();
            (body.uid, body.gid)
        };
        let uid = uid.filter(|&uid| uid != old_uid);
        let gid = gid.filter(|&gid| gid != old_gid);
        let foreign = gid.is_some_and(|gid| !self.cred.in_group(gid));
        if (uid.is_some() || foreign) && !self.rules() {
            return Err(Errno::EACCES);
        }
        if let Some(uid) = uid {
            let user = self.state.user(uid);
            let mut body = key.body.lock();
            let size = key.name_size() + body.size();
            if !self.keys.limits.allow(&user, 1, size) {
                return Err(Errno::EDQUOT);
            }
            user.take(1, size);
            body.user.give_back(1, size);
            (body.user, body.uid) = (user, uid);
        }
        if let Some(gid) = gid {
            key.body.lock().gid = gid;
        }
        Ok(())
    }

    /// `KEYCTL_SETPERM`.
    pub fn set_permissions(&mut self, id: i32, perm: u32) -> Result<()> {
        if perm & !PERMISSIONS != 0 {
            return Err(Errno::EINVAL);
        }
        let key = self.find_any(id, Missing::Make, Need::SetAttr)?.key;
        let mut body = key.body.lock();
        if body.uid != self.cred.fsuid && !self.rules() {
            return Err(Errno::EACCES);
        }
        body.perm = perm;
        Ok(())
    }

    /// `KEYCTL_SET_TIMEOUT`: has a key expire in `seconds`, or never for 0.
    pub fn set_timeout(&mut self, id: i32, seconds: u32) -> Result<()> {
        let key = self.find_any(id, Missing::Make, Need::SetAttr)?.key;
        let expiry = self.now.saturating_add(seconds.into());
        key.body.lock().expiry = (seconds != 0).then_some(expiry);
        Ok(())
    }

    /// `KEYCTL_RESTRICT_KEYRING`: closes a keyring to new keys, or opens it
    /// only to what a type of keys that checks others vouches for, which no
    /// type here does.
    pub fn restrict(&mut self, id: i32, by: Option<&[u8]>) -> Result<()> {
        let key = self.find(id, Missing::Fail, Need::SetAttr)?.key;
        if key.kind() != KeyType::Keyring {
            return Err(Errno::ENOTDIR);
        }
        if let Some(by) = by {
            return Err(match KeyType::named(by) {
                Some(_) => Errno::ENOENT,
                None => Errno::ENOKEY,
            });
        }
        let mut body = key.body.lock();
        match core::mem::replace(&mut body.restricted, true) {
            true => Err(Errno::EEXIST),
            false => Ok(()),
        }
    }

    /// `KEYCTL_GET_SECURITY`: whether the thread may ask for the label of a
    /// key, which none has. One that it may not view is as good as none,
    /// unless the thread is the program that makes it, which none is.
    pub fn may_view(&mut self, id: i32) -> Result<()> {
        match self.find_any(id, Missing::Fail, Need::View) {
            Err(Errno::EACCES) => Err(Errno::ENOKEY),
            found => found.map(drop),
        }
    }

    /// `KEYCTL_SET_REQKEY_KEYRING`: remembers which keyring programs that
    /// make keys on request put them in, and returns the one before.
    pub fn set_default(&mut self, to: i32) -> Result<i32> {
        const NO_CHANGE: i32 = -1;
        let old = self.held.default;
        match to {
            NO_CHANGE => return Ok(old),
            THREAD => drop(self.name(THREAD_KEYRING, Missing::Make)?),
            PROCESS => drop(self.name(PROCESS_KEYRING, Missing::Make)?),
            DEFAULT | SESSION | USER | USER_SESSION | REQUESTOR => {}
            _ => return Err(Errno::EINVAL),
        }
        self.held.default = to;
        Ok(old)
    }

    /// The session keyring, for `KEYCTL_SESSION_TO_PARENT` to give it away.
    pub fn session_to_give(&mut self) -> Result<Arc<Key>> {
        Ok(self.find(SESSION_KEYRING, Missing::Fail, Need::Link)?.key)
    }

    /// `/proc/keys`: the keys the thread may view.
    pub fn table(&mut self, out: &mut impl Write) {
        let ns = &self.cred.user_ns;
        let own = possessed(&self.own_rings(), self.cred);
        for key in self.state.keys() {
            let possessed = own.contains(&key.serial);
            if key.permits(self.cred, possessed, Need::View).is_err() {
                continue;
            }
            let body = key.body.lock();
            let flag = |set: bool, letter: char| if set { letter } else { '-' };
            let (revoked, invalid) = (flag(body.revoked.is_some(), 'R'), flag(body.invalid, 'i'));
            let negative = flag(body.negative, 'N');
            // The look itself holds one.
            let uses = Arc::strong_count(&key) - 1;
            let left = time_left(&body, self.now);
            let (uid, gid) = (ns.shown_uid(body.uid), ns.shown_gid(body.gid));
            let _ = write!(
                out,
                "{:08x} I{revoked}-Q-{negative}{invalid} {uses:5} {left:>4} {:08x} {uid:5} {gid:5} {:<9} {}",
                key.serial,
                body.perm,
                key.kind().name(),
                String::from_utf8_lossy(key.description()),
            );
            let _ = match (key.kind(), body.links.len()) {
                _ if body.negative => writeln!(out),
                (KeyType::Keyring, 0) => writeln!(out, ": empty"),
                (KeyType::Keyring, count) => writeln!(out, ": {count}"),
                _ => writeln!(out, ": {}", body.payload.len()),
            };
        }
    }
}

/// Puts a link to `key` in `ring`, whose owner has room for it.
pub(crate) fn put(ring: &Key, key: &Arc<Key>) {
    let replaced = {
        let mut body = ring.body.lock();
        let replaced = body.links.insert(key.index.clone(), key.clone());
        if replaced.is_none() {
            body.user.take(0, LINK_BYTES);
        }
        replaced
    };
    drop(replaced);
}

fn time_left(body: &Body, now: i64) -> String {
    const MINUTE: i64 = 60;
    const HOUR: i64 = 60 * MINUTE;
    const DAY: i64 = 24 * HOUR;
    const WEEK: i64 = 7 * DAY;
    let Some(expiry) = body.expiry else {
        return "perm".into();
    };
    match expiry - now {
        ..=0 => "expd".into(),
        left @ ..MINUTE => format!("{left}s"),
        left @ ..HOUR => format!("{}m", left / MINUTE),
        left @ ..DAY => format!("{}h", left / HOUR),
        left @ ..WEEK => format!("{}d", left / DAY),
        left => format!("{}w", left / WEEK),
    }
}
