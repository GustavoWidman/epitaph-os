//! Waiting for a file to be ready.

use alloc::sync::Arc;

use abi::{uring::*, Errno};
use vfs::PollEvents;

use super::{Action, Context, Flow, Outcome, Stage};
use crate::{
    poll::ALWAYS,
    uring::{request::Request, Result, Ring},
};

pub(in crate::uring) struct Poll {
    events: PollEvents,
    repeats: bool,
}

/// The events that `raw` asks for, and those that a request always hears of:
/// besides the ones of `poll`, that the peer sends no more. What `epoll` has
/// beyond them says how it waits, which a request says otherwise.
fn events(raw: u32) -> PollEvents {
    PollEvents(raw & 0xffff) | ALWAYS | PollEvents::RDHUP
}

impl Poll {
    pub fn read(sqe: &Sqe) -> Result<Poll> {
        let repeats = sqe.len & IORING_POLL_ADD_MULTI != 0;
        let is_silent = sqe.flags & IOSQE_CQE_SKIP_SUCCESS != 0;
        if sqe.len & !IORING_POLL_ADD_MULTI != 0 || repeats && is_silent {
            return Err(Errno::EINVAL);
        }
        Ok(Poll {
            events: events(sqe.op_flags),
            repeats,
        })
    }

    pub fn run(&mut self, context: &Context) -> Flow {
        let file = context.file();
        self.repeats &= !context.is_echo;
        if self.repeats && context.stage == Stage::First && file.poll_head().is_some() {
            // What is there once it watches is the first result.
            return Flow::Ready(self.events);
        }
        let ready = file.poll() & self.events;
        if ready.0 == 0 {
            return match file.poll_head() {
                Some(_) => Flow::Ready(self.events),
                None => Flow::Done(Outcome::error(Errno::EINVAL)),
            };
        }
        let goes_on = self.repeats && file.poll_head().is_some();
        if goes_on && context.post_more(ready.0 as i32, 0) {
            return Flow::Ready(self.events);
        }
        Flow::Done(Outcome::ok(ready.0.into()))
    }
}

/// `POLL_REMOVE`: ends a poll, or changes what it waits for.
pub(in crate::uring) struct Removal {
    user_data: u64,
    events: Option<PollEvents>,
    repeats: bool,
    new_user_data: Option<u64>,
}

impl Removal {
    pub fn read(sqe: &Sqe) -> Result<Removal> {
        let flags = sqe.len;
        let known =
            IORING_POLL_UPDATE_EVENTS | IORING_POLL_UPDATE_USER_DATA | IORING_POLL_ADD_MULTI;
        let renames = flags & IORING_POLL_UPDATE_USER_DATA != 0;
        let changes = flags & IORING_POLL_UPDATE_EVENTS != 0;
        let wrong = flags & !known != 0
            || flags == IORING_POLL_ADD_MULTI
            || !renames && sqe.off != 0
            || !changes && sqe.op_flags != 0;
        if wrong {
            return Err(Errno::EINVAL);
        }
        Ok(Removal {
            user_data: sqe.addr,
            events: changes.then(|| events(sqe.op_flags)),
            repeats: flags & IORING_POLL_ADD_MULTI != 0,
            new_user_data: renames.then_some(sqe.off),
        })
    }

    pub fn run(&self, ring: &Arc<Ring>) -> Result {
        let is_meant = |request: &Request| request.op() == Op::POLL_ADD;
        let request = ring
            .find(Some(self.user_data), is_meant)
            .ok_or(Errno::ENOENT)?;
        if self.events.is_none() && self.new_user_data.is_none() {
            return request.cancel();
        }
        let mut body = request.seize().ok_or(Errno::EALREADY)?;
        if let Some(user_data) = self.new_user_data {
            request.rename(user_data);
        }
        if let (Some(events), Action::Poll(poll)) = (self.events, &mut body.action) {
            poll.events = events;
            poll.repeats = self.repeats;
        }
        request.resume(body);
        Ok(0)
    }
}
