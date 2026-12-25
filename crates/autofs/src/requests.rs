//! What a daemon has yet to answer, by the name each request is for.
//!
//! All who come for one name share its request, and it is there for as long
//! as one of them is, or the daemon works on it. So many can be with the
//! daemon at a time and no more: [`MOST`] of one autofs, of which one user
//! has [`MOST_OF_USER`]. Another one waits for a place, which costs no more
//! than the threads that wait with it, and goes with the last of them.
//! Whoever leaves a place hands it on to one that waits. To let a mount
//! expire takes no place: only the daemon asks for that.

use alloc::{collections::BTreeMap, vec::Vec};
use core::ops::Bound;

use abi::Errno;

use crate::packet::{Kind, Requester};

/// How many mounts one autofs asks for at a time.
pub const MOST: usize = 1024;
/// How many of them are for one user, who is not root.
pub const MOST_OF_USER: usize = 128;

/// A request to make.
pub struct New<S> {
    /// Names it in the answer. Not 0, and no other request has it.
    pub token: u32,
    /// Whose it is, whatever user namespace they are in.
    pub user: u32,
    pub requester: Requester,
    /// The user and the group who the mount is for.
    pub owner: (u32, u32),
    /// Wakes who waits with it.
    pub signal: S,
}

/// A request that the daemon works on, for another kernel to go on with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sent<'a> {
    pub token: u32,
    pub kind: Kind,
    pub name: &'a [u8],
    pub user: u32,
    pub owner: (u32, u32),
    /// How many wait with it.
    pub visitors: usize,
}

pub struct Request<S> {
    pub kind: Kind,
    pub name: Vec<u8>,
    pub requester: Requester,
    owner: (u32, u32),
    user: u32,
    signal: S,
    stage: Stage,
    /// How many wait with it.
    visitors: usize,
    /// How many of the daemon wait with it once they make their call again.
    /// They could not find it by its name, as it keeps others from that.
    returning: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// Waits for a place, in this turn.
    Queued(u64),
    /// May be written to the pipe.
    Placed,
    /// Somebody writes it, or has yet to say that it is to be written.
    Held,
    /// The daemon works on it.
    Written,
    Answered(Result<(), Errno>),
}

/// What an answer ends.
pub struct Answered<S> {
    pub kind: Kind,
    pub name: Vec<u8>,
    pub owner: (u32, u32),
    /// Of who waited for it.
    pub signal: S,
    /// Of who waits with the request that has its place now.
    pub next: Option<S>,
}

#[derive(Default)]
struct User {
    /// How many places it has.
    places: usize,
    /// The tokens of those that wait for one, by their turn.
    queue: BTreeMap<u64, u32>,
}

impl User {
    fn may_have_more(&self, uid: u32) -> bool {
        uid == 0 || self.places < MOST_OF_USER
    }
}

pub struct Requests<S> {
    all: BTreeMap<u32, Request<S>>,
    /// The tokens of those without an answer.
    names: BTreeMap<Vec<u8>, u32>,
    /// Those with places or waiting for one.
    users: BTreeMap<u32, User>,
    places: usize,
    next_turn: u64,
}

impl<S> Default for Requests<S> {
    fn default() -> Self {
        Requests {
            all: BTreeMap::new(),
            names: BTreeMap::new(),
            users: BTreeMap::new(),
            places: 0,
            next_turn: 0,
        }
    }
}

impl<S: Clone> Requests<S> {
    /// The one for `name` that has no answer.
    pub fn find(&self, name: &[u8]) -> Option<(u32, Kind)> {
        let token = *self.names.get(name)?;
        Some((token, self.all[&token].kind))
    }

    /// The one to unmount all that is below a directory that `name` is in, or
    /// what is at `name` itself.
    pub fn find_expiry(&self, name: &[u8]) -> Option<u32> {
        let slashes = name.iter().enumerate().filter(|(_, &byte)| byte == b'/');
        let ends = slashes.map(|(at, _)| at).chain([name.len()]);
        ends.map(|end| self.find(&name[..end]))
            .find_map(|found| found.filter(|(_, kind)| *kind == Kind::Expire))
            .map(|(token, _)| token)
    }

    /// Whether there is one for `name`, for a directory it is in or for
    /// something below it.
    pub fn has_near(&self, name: &[u8]) -> bool {
        let start = [name, b"/"].concat();
        let after = (Bound::Included(&*start), Bound::Unbounded);
        let mut below = self.names.range::<[u8], _>(after);
        self.find(name).is_some()
            || self.find_expiry(name).is_some()
            || below
                .next()
                .is_some_and(|(name, _)| name.starts_with(&start))
    }

    /// Makes one for `name`, which has none, with the caller waiting for it.
    /// One to let a mount expire is written once the caller says that it is
    /// [not yet](Requests::written).
    pub fn make(&mut self, kind: Kind, name: &[u8], new: New<S>) {
        let stage = match kind {
            Kind::Missing => self.take_place(new.user, new.token),
            Kind::Expire => Stage::Held,
        };
        let request = Request {
            kind,
            name: name.to_vec(),
            requester: new.requester,
            owner: new.owner,
            user: new.user,
            signal: new.signal,
            stage,
            visitors: 1,
            returning: 0,
        };
        self.names.insert(name.to_vec(), new.token);
        self.all.insert(new.token, request);
    }

    /// One more waits for the one with `token`.
    pub fn join(&mut self, token: u32) {
        if let Some(request) = self.all.get_mut(&token) {
            request.visitors += 1;
        }
    }

    /// Who waited for the one with `token` goes. If that was all it was
    /// there for, it goes too, and its place to the one whose signal this
    /// returns.
    pub fn leave(&mut self, token: u32) -> Option<S> {
        let request = self.all.get_mut(&token)?;
        request.visitors -= 1;
        match request.stage {
            _ if request.visitors > 0 => None,
            Stage::Written => None,
            Stage::Answered(_) => {
                self.all.remove(&token);
                None
            }
            _ => self.end(token, Ok(()))?.next,
        }
    }

    /// Of those that the daemon works on, the one with the next token after
    /// `last`. Whoever waits with another makes a new one under the next kernel.
    pub fn sent_after(&self, last: u32) -> Option<Sent<'_>> {
        let mut later = self.all.range((Bound::Excluded(last), Bound::Unbounded));
        let sent = later.find(|(_, request)| request.stage == Stage::Written);
        sent.map(|(&token, request)| Sent {
            token,
            kind: request.kind,
            name: &request.name,
            user: request.user,
            owner: request.owner,
            visitors: request.visitors,
        })
    }

    /// Goes on with one that another kernel sent, for a name that has none.
    /// Those who wait are yet to come again.
    pub fn go_on(&mut self, sent: Sent<'_>, signal: S) {
        if sent.kind == Kind::Missing {
            self.places += 1;
            self.with_user(sent.user, |user| user.places += 1);
        }
        let request = Request {
            kind: sent.kind,
            name: sent.name.to_vec(),
            // Only the packet says it.
            requester: Requester::default(),
            owner: sent.owner,
            user: sent.user,
            signal,
            stage: Stage::Written,
            visitors: 0,
            returning: match sent.kind {
                Kind::Missing => 0,
                Kind::Expire => sent.visitors,
            },
        };
        self.names.insert(sent.name.to_vec(), sent.token);
        self.all.insert(sent.token, request);
    }

    /// Has someone wait again for a mount to expire, as they did under the last
    /// kernel, if somebody has yet to. Returns the token.
    pub fn return_to_expiry(&mut self) -> Option<u32> {
        let mut all = self.all.iter_mut();
        let (&token, request) = all.find(|(_, request)| request.returning > 0)?;
        request.returning -= 1;
        request.visitors += 1;
        Some(token)
    }

    /// The signal of the one with `token`.
    pub fn signal(&self, token: u32) -> Option<S> {
        Some(self.all.get(&token)?.signal.clone())
    }

    /// The answer to the one with `token`, for who waits for it.
    pub fn answer_to(&self, token: u32) -> Option<Result<(), Errno>> {
        match self.all.get(&token)?.stage {
            Stage::Answered(result) => Some(result),
            _ => None,
        }
    }

    /// Whether the one with `token` only needs room in the pipe.
    pub fn needs_room(&self, token: u32) -> bool {
        let stage = self.all.get(&token).map(|request| request.stage);
        matches!(stage, Some(Stage::Placed | Stage::Held))
    }

    /// The one with `token`, for the caller to write if nobody has, who then
    /// says whether it [is written](Requests::written).
    pub fn to_write(&mut self, token: u32) -> Option<&Request<S>> {
        let request = self.all.get_mut(&token)?;
        if request.stage != Stage::Placed {
            return None;
        }
        request.stage = Stage::Held;
        Some(request)
    }

    /// Whether the one with `token`, which the caller holds, is written, or
    /// yet to be.
    pub fn written(&mut self, token: u32, is_written: bool) {
        let request = self.all.get_mut(&token);
        // The answer may be there first.
        if let Some(request) = request.filter(|request| request.stage == Stage::Held) {
            request.stage = match is_written {
                true => Stage::Written,
                false => Stage::Placed,
            };
        }
    }

    /// Answers the one with `token`. `None` if there is none that waits for
    /// an answer.
    pub fn end(&mut self, token: u32, result: Result<(), Errno>) -> Option<Answered<S>> {
        let request = self.all.get_mut(&token)?;
        if let Stage::Answered(_) = request.stage {
            return None;
        }
        let before = core::mem::replace(&mut request.stage, Stage::Answered(result));
        let (kind, user, owner) = (request.kind, request.user, request.owner);
        let (name, signal) = (request.name.clone(), request.signal.clone());
        if request.visitors == 0 {
            self.all.remove(&token);
        }
        let next = match before {
            Stage::Queued(turn) => {
                self.with_user(user, |user| user.queue.remove(&turn));
                None
            }
            _ if kind == Kind::Expire => None,
            _ => self.leave_place(user),
        };
        self.names.remove(&name);
        Some(Answered {
            kind,
            name,
            owner,
            signal,
            next,
        })
    }

    /// Answers all with `result`, and returns their signals.
    pub fn end_all(&mut self, result: Result<(), Errno>) -> Vec<S> {
        self.names.clear();
        self.users.clear();
        self.places = 0;
        self.all.retain(|_, request| request.visitors > 0);
        let waiting = self.all.values_mut();
        let waiting = waiting.filter(|request| !matches!(request.stage, Stage::Answered(_)));
        waiting
            .map(|request| {
                request.stage = Stage::Answered(result);
                request.signal.clone()
            })
            .collect()
    }

    fn with_user<R>(&mut self, uid: u32, change: impl FnOnce(&mut User) -> R) -> R {
        let user = self.users.entry(uid).or_default();
        let result = change(user);
        if user.places == 0 && user.queue.is_empty() {
            self.users.remove(&uid);
        }
        result
    }

    fn take_place(&mut self, uid: u32, token: u32) -> Stage {
        let (is_room, turn) = (self.places < MOST, self.next_turn);
        let stage = self.with_user(uid, |user| {
            if is_room && user.may_have_more(uid) {
                user.places += 1;
                return Stage::Placed;
            }
            user.queue.insert(turn, token);
            Stage::Queued(turn)
        });
        match stage {
            Stage::Placed => self.places += 1,
            _ => self.next_turn += 1,
        }
        stage
    }

    /// Takes a place from the user `uid` and gives it to the next user after
    /// that who waits for one and may have it, or to the same.
    fn leave_place(&mut self, uid: u32) -> Option<S> {
        self.places -= 1;
        self.with_user(uid, |user| user.places -= 1);
        let after = self.users.range((Bound::Excluded(uid), Bound::Unbounded));
        let mut users = after.chain(self.users.range(..=uid));
        let (&next, _) =
            users.find(|(uid, user)| !user.queue.is_empty() && user.may_have_more(**uid))?;
        let (_, token) = self.with_user(next, |user| {
            user.places += 1;
            user.queue.pop_first()
        })?;
        self.places += 1;
        let request = self.all.get_mut(&token)?;
        request.stage = Stage::Placed;
        Some(request.signal.clone())
    }
}
