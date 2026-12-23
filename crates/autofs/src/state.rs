//! What one autofs goes through. The caller holds a lock over it, and lets
//! go of that to wait and to write to the pipe.
//!
//! There is one directory, so there is one request at a time, and all who
//! wait at the directory wait for the answer to that one.

use abi::Errno;

use crate::packet::Kind;

/// Does not look at when a mount was last used: `AUTOFS_EXP_IMMEDIATE`.
const IMMEDIATE: u32 = 1;
/// Nor at whether somebody uses it: `AUTOFS_EXP_FORCED`.
const FORCED: u32 = 4;

/// What someone at the directory has to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// To go on, and to stay at the directory if nothing is mounted there.
    Pass,
    /// To go on into what is mounted there, and to look again if it is gone.
    Enter,
    /// To wait for the answer to the request with this token, and then to
    /// look again.
    Wait(u32),
    /// To wait for the same, and to look again whatever the answer is: the
    /// mount may have stayed.
    Outlast(u32),
    /// To write the request to the pipe, and then the same.
    Ask(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Request {
    token: u32,
    kind: Kind,
    /// Who made the kernel ask.
    owner: (u32, u32),
}

/// The answer to the last request. Who waited for an earlier one looks at
/// the directory again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Answer {
    token: u32,
    result: Result<(), Errno>,
}

#[derive(Debug)]
pub struct State {
    has_daemon: bool,
    request: Option<Request>,
    answer: Option<Answer>,
    /// The user and the group for whom something was mounted last.
    owner: (u32, u32),
    /// In nanoseconds, by a clock that does not go back.
    last_used: u64,
    /// After how many seconds without a use a mount is idle. 0 for never.
    timeout: u64,
}

impl State {
    /// One with a daemon.
    pub fn new(now: u64) -> State {
        State {
            has_daemon: true,
            request: None,
            answer: None,
            owner: (0, 0),
            last_used: now,
            timeout: 0,
        }
    }

    pub fn has_daemon(&self) -> bool {
        self.has_daemon
    }

    pub fn owner(&self) -> (u32, u32) {
        self.owner
    }

    pub fn timeout(&self) -> u64 {
        self.timeout
    }

    /// Returns what it was.
    pub fn set_timeout(&mut self, seconds: u64) -> u64 {
        core::mem::replace(&mut self.timeout, seconds)
    }

    /// Someone who is not the daemon comes to the directory at `now`, for
    /// `owner`. Something is mounted there if it `is_covered`, and is to be
    /// if whoever comes `wants` it. A new request gets `token`.
    pub fn arrive(
        &mut self,
        now: u64,
        is_covered: bool,
        wants: bool,
        owner: (u32, u32),
        token: impl FnOnce() -> u32,
    ) -> Step {
        if !self.has_daemon {
            return Step::Pass;
        }
        // Also with a mount: it may be going, or not be ready.
        if let Some(request) = self.request {
            return match request.kind {
                Kind::Missing => Step::Wait(request.token),
                Kind::Expire => Step::Outlast(request.token),
            };
        }
        match (is_covered, wants) {
            (true, _) => Step::Enter,
            (false, false) => Step::Pass,
            (false, true) => {
                self.last_used = now;
                Step::Ask(self.ask(Kind::Missing, owner, token()))
            }
        }
    }

    /// Whether someone who comes like that would make a new request.
    pub fn asks(&self, is_covered: bool, wants: bool) -> bool {
        self.has_daemon && self.request.is_none() && !is_covered && wants
    }

    /// Whether someone who comes like that would have to wait.
    pub fn makes_wait(&self, is_covered: bool, wants: bool) -> bool {
        self.has_daemon && self.request.is_some() || self.asks(is_covered, wants)
    }

    /// Someone uses what is mounted, or the directory.
    pub fn touch(&mut self, now: u64) {
        self.last_used = now;
    }

    fn ask(&mut self, kind: Kind, owner: (u32, u32), token: u32) -> u32 {
        self.request = Some(Request { token, kind, owner });
        token
    }

    /// The answer to the request with `token`; `None` while there is none.
    pub fn answer_to(&self, token: u32) -> Option<Result<(), Errno>> {
        if self.request.is_some_and(|request| request.token == token) {
            return None;
        }
        let answer = self.answer.filter(|answer| answer.token == token);
        Some(answer.map_or(Ok(()), |answer| answer.result))
    }

    /// The daemon answers the request with `token`: `EINVAL` if there is no
    /// such.
    pub fn answer(&mut self, now: u64, token: u32, result: Result<(), Errno>) -> Result<(), Errno> {
        let request = self.request.filter(|request| request.token == token);
        let request = request.ok_or(Errno::EINVAL)?;
        self.request = None;
        self.answer = Some(Answer { token, result });
        // Also after a failure, so that the daemon is not asked again at once.
        self.last_used = now;
        if request.kind == Kind::Missing && result.is_ok() {
            self.owner = request.owner;
        }
        Ok(())
    }

    /// Goes on without a daemon. Who waits gets `ENOENT`, and nobody waits
    /// from here on.
    pub fn lose_daemon(&mut self) {
        self.has_daemon = false;
        if let Some(Request { token, .. }) = self.request.take() {
            let result = Err(Errno::ENOENT);
            self.answer = Some(Answer { token, result });
        }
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

    /// The daemon wants to unmount what is idle, which `is_used` or not. The
    /// step is [`Step::Wait`] or [`Step::Ask`], after which
    /// nobody gets into the mount until the answer: the caller looks again
    /// whether it is used, and [gives up](State::give_up) or writes to the
    /// pipe. `EAGAIN` if there is nothing to do, and
    /// `ENOENT` without a daemon.
    pub fn expire(
        &mut self,
        now: u64,
        how: u32,
        is_used: bool,
        token: impl FnOnce() -> u32,
    ) -> Result<Step, Errno> {
        match self.request {
            Some(request) if request.kind == Kind::Expire => return Ok(Step::Wait(request.token)),
            Some(_) => return Err(Errno::EAGAIN),
            None => {}
        }
        if State::heeds_use(how) && is_used {
            self.last_used = now;
            return Err(Errno::EAGAIN);
        }
        if how & (FORCED | IMMEDIATE) == 0 && !self.is_idle(now) {
            return Err(Errno::EAGAIN);
        }
        if !self.has_daemon {
            return Err(Errno::ENOENT);
        }
        Ok(Step::Ask(self.ask(Kind::Expire, (0, 0), token())))
    }

    fn is_idle(&self, now: u64) -> bool {
        let timeout = self.timeout.saturating_mul(1_000_000_000);
        timeout != 0 && now.saturating_sub(self.last_used) >= timeout
    }

    /// Takes back the request with `token`, which the daemon was not told
    /// of.
    pub fn give_up(&mut self, now: u64, token: u32) {
        if self.request.is_some_and(|request| request.token == token) {
            self.request = None;
            self.last_used = now;
        }
    }
}
