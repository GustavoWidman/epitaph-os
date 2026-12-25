//! What one autofs goes through. The caller holds a lock over it, and lets
//! go of that to wait and to write to the pipe.

use abi::Errno;

use crate::{
    packet::Kind,
    requests::{Answered, New, Requests},
};

/// Does not look at when a mount was last used: `AUTOFS_EXP_IMMEDIATE`.
const IMMEDIATE: u32 = 1;
/// Offers the mounts below a name one by one: `AUTOFS_EXP_LEAVES`.
const LEAVES: u32 = 2;
/// Nor at whether somebody uses it: `AUTOFS_EXP_FORCED`.
const FORCED: u32 = 4;

/// What is at a place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum There {
    /// No directory yet. Whoever comes wants one.
    Nothing,
    /// An empty directory, for something to be mounted on.
    Bare,
    /// A directory that something is mounted on.
    Covered,
    /// Something instead of a mount: a symlink, or a directory with others
    /// in it.
    Made,
}

/// Someone who is not the daemon, at a place where something is to be
/// mounted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Visit<'a> {
    /// Of the place, from the root on, and empty for the root.
    pub name: &'a [u8],
    pub there: There,
    /// Something is to be mounted for them.
    pub wants: bool,
}

/// What someone at a place has to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// To go on, and to stay there if nothing is mounted.
    Pass,
    /// To go on into what is mounted there, and to look again if it is gone.
    Enter,
    /// To wait for the answer to the request with this token, and then to
    /// look again.
    Wait(u32),
    /// To wait for the same, and to look again whatever the answer is: the
    /// mount may have stayed.
    Outlast(u32),
    /// To wait for the answer to a new request.
    Ask(u32),
}

/// What is known of one place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place {
    /// The user and the group for whom something was mounted last.
    pub owner: (u32, u32),
    /// In nanoseconds, by a clock that does not go back.
    pub last_used: u64,
    /// After how many seconds without a use it is idle, if that is not what
    /// the autofs says. 0 for never.
    pub timeout: Option<u64>,
}

impl Place {
    pub fn new(now: u64) -> Place {
        Place {
            owner: (0, 0),
            last_used: now,
            timeout: None,
        }
    }

    /// Has it idle after `timeout` seconds, or, with [`u64::MAX`], after as
    /// many as others of its autofs, which is after `others`. Returns what it
    /// was.
    pub fn set_timeout(&mut self, timeout: u64, others: u64) -> u64 {
        let own = (timeout != u64::MAX).then_some(timeout);
        let before = core::mem::replace(&mut self.timeout, own);
        // Linux tells the one of the others for one that is never idle.
        before.filter(|&before| before != 0).unwrap_or(others)
    }

    /// Has it idle after as long as `other`, which it is below.
    pub fn follow(&mut self, other: &Place) {
        self.timeout = other.timeout;
    }

    /// Someone uses the place, or what is mounted there.
    pub fn touch(&mut self, now: u64) {
        self.last_used = now;
    }

    /// The daemon has answered a request for the place with `result`.
    pub fn hear<S>(&mut self, now: u64, answered: &Answered<S>, result: Result<(), Errno>) {
        // Also after a failure, so that the daemon is not asked again at once.
        self.last_used = now;
        if answered.kind == Kind::Missing && result.is_ok() {
            self.owner = answered.owner;
        }
    }

    /// Whether nobody has used it for its timeout, or for the one of the
    /// `others` if it has none.
    fn is_idle(&self, now: u64, others: u64) -> bool {
        let timeout = self.timeout.unwrap_or(others).saturating_mul(1_000_000_000);
        timeout != 0 && now.saturating_sub(self.last_used) >= timeout
    }
}

pub struct State<S> {
    has_daemon: bool,
    pub requests: Requests<S>,
    /// After how many seconds without a use a mount is idle. 0 for never.
    timeout: u64,
}

impl<S: Clone> State<S> {
    /// One with a daemon.
    #[expect(clippy::new_without_default, reason = "a daemon is no default")]
    pub fn new() -> State<S> {
        State {
            has_daemon: true,
            requests: Requests::default(),
            timeout: 0,
        }
    }

    /// One of the last kernel, whose daemon is yet to [come](State::gain_daemon).
    pub fn arrived(requests: Requests<S>, timeout: u64) -> State<S> {
        State {
            has_daemon: false,
            requests,
            timeout,
        }
    }

    pub fn has_daemon(&self) -> bool {
        self.has_daemon
    }

    pub fn timeout(&self) -> u64 {
        self.timeout
    }

    /// Returns what it was.
    pub fn set_timeout(&mut self, seconds: u64) -> u64 {
        core::mem::replace(&mut self.timeout, seconds)
    }

    /// Someone comes. If they have to wait for a request, they count as one
    /// who does until they [leave](Requests::leave) it.
    pub fn arrive(&mut self, visit: &Visit, new: impl FnOnce() -> New<S>) -> Step {
        if self.asks(visit) {
            let new = new();
            let token = new.token;
            self.requests.make(Kind::Missing, visit.name, new);
            return Step::Ask(token);
        }
        // Also with a mount: it may be going, or not be ready.
        if let Some((token, kind)) = self.pending(visit) {
            self.requests.join(token);
            return match kind {
                Kind::Missing => Step::Wait(token),
                Kind::Expire => Step::Outlast(token),
            };
        }
        match visit.there {
            There::Covered if self.has_daemon => Step::Enter,
            _ => Step::Pass,
        }
    }

    /// The request that changes what is at the place.
    fn pending(&self, visit: &Visit) -> Option<(u32, Kind)> {
        let expiry = || Some((self.requests.find_expiry(visit.name)?, Kind::Expire));
        self.requests.find(visit.name).or_else(expiry)
    }

    /// Whether someone who comes like that would make a new request.
    pub fn asks(&self, visit: &Visit) -> bool {
        let lacks = match visit.there {
            There::Nothing => true,
            There::Bare => visit.wants,
            There::Covered | There::Made => false,
        };
        self.has_daemon && lacks && self.pending(visit).is_none()
    }

    /// Whether someone who comes like that would have to wait.
    pub fn makes_wait(&self, visit: &Visit) -> bool {
        self.asks(visit) || self.pending(visit).is_some()
    }

    /// The daemon answers the request with `token`: `EINVAL` if there is no
    /// such.
    pub fn answer(&mut self, token: u32, result: Result<(), Errno>) -> Result<Answered<S>, Errno> {
        self.requests.end(token, result).ok_or(Errno::EINVAL)
    }

    /// Goes on without a daemon. Who waits gets `ENOENT`, once each of the
    /// signals is given, and nobody waits from here on.
    pub fn lose_daemon(&mut self) -> alloc::vec::Vec<S> {
        self.has_daemon = false;
        self.requests.end_all(Err(Errno::ENOENT))
    }

    /// `EBUSY` if there still is one.
    pub fn gain_daemon(&mut self) -> Result<(), Errno> {
        match self.has_daemon {
            true => Err(Errno::EBUSY),
            false => {
                self.has_daemon = true;
                Ok(())
            }
        }
    }

    /// Whether `how`, a set of `AUTOFS_EXP_*`, says to look at whether
    /// somebody uses the mount.
    pub fn heeds_use(how: u32) -> bool {
        how & FORCED == 0
    }

    /// Whether `how` has the mounts below a name expire one by one, and not
    /// all of them with the name.
    pub fn takes_leaves(how: u32) -> bool {
        how & LEAVES != 0
    }

    /// The daemon wants to unmount what is mounted at `place`, called `name`,
    /// if it is idle. It `is_used` or not. The step is [`Step::Wait`] or
    /// [`Step::Ask`], after which nobody gets into the mount until the
    /// answer: who asks looks again whether it is used, and answers the
    /// request itself or lets it be [written](Requests::written). `EAGAIN`
    /// if there is nothing to do, and `ENOENT` without a daemon.
    pub fn expire(
        &mut self,
        place: &mut Place,
        name: &[u8],
        now: u64,
        how: u32,
        is_used: bool,
        new: impl FnOnce() -> New<S>,
    ) -> Result<Step, Errno> {
        match self.requests.find(name) {
            Some((token, Kind::Expire)) => {
                self.requests.join(token);
                return Ok(Step::Wait(token));
            }
            Some(_) => return Err(Errno::EAGAIN),
            None => {}
        }
        if Self::heeds_use(how) && is_used {
            place.touch(now);
            return Err(Errno::EAGAIN);
        }
        if how & (FORCED | IMMEDIATE) == 0 && !place.is_idle(now, self.timeout) {
            return Err(Errno::EAGAIN);
        }
        if !self.has_daemon {
            return Err(Errno::ENOENT);
        }
        let new = new();
        let token = new.token;
        self.requests.make(Kind::Expire, name, new);
        Ok(Step::Ask(token))
    }
}
