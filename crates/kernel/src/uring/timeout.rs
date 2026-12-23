//! Requests that are about time: timeouts, those that limit another request,
//! and their removal.

use alloc::{
    collections::BTreeMap,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    sync::atomic::{fence, Ordering},
    time::Duration,
};

use abi::{uring::*, Errno, Timespec};

use super::{
    ops::{Action, Context, Flow, Outcome},
    request::Request,
    Result, Ring,
};
use crate::{
    namespace::Clock,
    syscall::time::deadline_after,
    time::{self, Instant},
    uaccess,
};

/// When a timeout runs out.
#[derive(Clone, Copy)]
struct When {
    time: Duration,
    flags: u32,
}

impl When {
    /// As `flags` say of the time at `address`.
    fn read(address: u64, flags: u32) -> Result<When> {
        let time = if flags & IORING_TIMEOUT_IMMEDIATE_ARG == 0 {
            let time: Timespec = uaccess::read(address)?;
            // The nanoseconds may make up more than a second.
            let seconds = u64::try_from(time.tv_sec).map_err(|_| Errno::EINVAL)?;
            let nanos = u64::try_from(time.tv_nsec).map_err(|_| Errno::EINVAL)?;
            Duration::from_secs(seconds).saturating_add(Duration::from_nanos(nanos))
        } else {
            if address > i64::MAX as u64 {
                return Err(Errno::EINVAL);
            }
            Duration::from_nanos(address)
        };
        Ok(When { time, flags })
    }

    fn deadline(self) -> Instant {
        if self.flags & IORING_TIMEOUT_ABS == 0 {
            return deadline_after(self.time);
        }
        match self.flags & CLOCKS {
            IORING_TIMEOUT_REALTIME => time::instant_of(self.time),
            IORING_TIMEOUT_BOOTTIME => Clock::Boottime.instant(self.time),
            _ => Clock::Monotonic.instant(self.time),
        }
    }
}

pub(super) struct Timeout {
    when: When,
    /// When it runs out, from when on it is made.
    deadline: Option<Instant>,
    /// The results it waits for, from when on it is made, if it counts any.
    count: Option<Count>,
    /// How often it is yet to run out, 0 for ever, if it does more than once.
    repeats: Option<u32>,
    /// The request it limits.
    head: Option<Weak<Request>>,
}

/// How many results a timeout waits for.
#[derive(Clone, Copy)]
pub(super) enum Count {
    /// From when on it is made, or from the start of the submission that makes
    /// it.
    More(u32),
    /// Until there have been as many on the ring.
    Until(i64),
}

/// The timeouts that also end once there have been enough results, by how
/// many that are and by their address.
pub(super) type Counted = BTreeMap<(i64, usize), Weak<Request>>;

const CLOCKS: u32 = IORING_TIMEOUT_BOOTTIME | IORING_TIMEOUT_REALTIME;

impl Timeout {
    pub fn read(sqe: &Sqe, is_linked: bool) -> Result<Timeout> {
        let flags = sqe.op_flags;
        let known = IORING_TIMEOUT_ABS
            | CLOCKS
            | IORING_TIMEOUT_ETIME_SUCCESS
            | IORING_TIMEOUT_MULTISHOT
            | IORING_TIMEOUT_IMMEDIATE_ARG;
        let repeats = flags & IORING_TIMEOUT_MULTISHOT != 0;
        let wrong = flags & !known != 0
            || flags & CLOCKS == CLOCKS
            || repeats && flags & IORING_TIMEOUT_ABS != 0
            || is_linked && sqe.off != 0
            || sqe.len != 1;
        if wrong {
            return Err(Errno::EINVAL);
        }
        let off = sqe.off as u32;
        Ok(Timeout {
            when: When::read(sqe.addr, flags)?,
            deadline: None,
            count: (!repeats && off > 0).then_some(Count::More(off)),
            repeats: repeats.then_some(off),
            head: None,
        })
    }

    /// The same, as what limits `head`.
    pub fn for_head(self, head: &Arc<Request>) -> Timeout {
        Timeout {
            head: Some(Arc::downgrade(head)),
            ..self
        }
    }

    /// How many results on the ring end it.
    pub fn until(&self) -> Option<i64> {
        match self.count {
            Some(Count::Until(until)) => Some(until),
            _ => None,
        }
    }

    /// Has it run out at another time and count no results. How it ends and
    /// the clock it goes by stay as they were.
    fn change(&mut self, when: When) -> Result<Instant> {
        if self.repeats.is_some() && when.flags & IORING_TIMEOUT_ABS != 0 {
            return Err(Errno::EINVAL);
        }
        let kept = self.when.flags & !IORING_TIMEOUT_ABS;
        self.when = When {
            time: when.time,
            flags: kept | when.flags,
        };
        self.count = None;
        let deadline = self.when.deadline();
        self.deadline = Some(deadline);
        Ok(deadline)
    }

    pub fn run(&mut self, context: &Context) -> Flow {
        let Some(deadline) = self.deadline else {
            let deadline = self.when.deadline();
            self.deadline = Some(deadline);
            if let Some(Count::More(count)) = self.count {
                let completions = &context.ring.completions;
                let come = match context.is_prompt {
                    true => completions.counted_before(),
                    false => completions.counted(),
                };
                self.count = Some(Count::Until(come + i64::from(count)));
            }
            let is_over = time::now() >= deadline;
            if is_over && self.when.flags & IORING_TIMEOUT_ABS != 0 {
                // No result had a chance to come first.
                self.count = None;
                return self.run(context);
            }
            return Flow::Timer(deadline, self.until());
        };
        let counted = || context.ring.completions.counted();
        if self.until().is_some_and(|until| counted() >= until) {
            context.ring.count_timeout();
            return Flow::Done(Outcome::ok(0));
        }
        if time::now() < deadline {
            return Flow::Timer(deadline, self.until());
        }
        if let Some(head) = &self.head {
            let result = head.upgrade().map_or(Ok(0), |head| head.cancel());
            let mut outcome = match result {
                Ok(0) => Outcome::error(Errno::ETIME),
                result => result.into(),
            };
            // It has done what it is for.
            outcome.has_failed = false;
            return Flow::Done(outcome);
        }
        context.ring.count_timeout();
        let mut outcome = Outcome::error(Errno::ETIME);
        outcome.has_failed = self.when.flags & IORING_TIMEOUT_ETIME_SUCCESS == 0;
        match &mut self.repeats {
            None | Some(1) => Flow::Done(outcome),
            Some(left) => {
                *left = left.saturating_sub(1);
                // Without its thread it says so once, and that it is over.
                if context.is_orphan || !context.post_more(outcome.res, 0) {
                    return Flow::Done(outcome);
                }
                // From when it was due, so that it does not fall behind.
                let next = (deadline + self.when.time).max(time::now());
                self.deadline = Some(next);
                Flow::Timer(next, None)
            }
        }
    }
}

/// `TIMEOUT_REMOVE`: ends a timeout, or changes when it runs out.
pub(super) struct Removal {
    user_data: u64,
    when: Option<When>,
    op: Op,
}

impl Removal {
    pub fn read(sqe: &Sqe) -> Result<Removal> {
        const UPDATES: u32 = IORING_TIMEOUT_UPDATE | IORING_LINK_TIMEOUT_UPDATE;
        let flags = sqe.op_flags;
        let is_update = flags & UPDATES != 0;
        if sqe.flags & IOSQE_FIXED_FILE != 0
            || !is_update && flags != 0
            || flags & !(UPDATES | IORING_TIMEOUT_ABS | IORING_TIMEOUT_IMMEDIATE_ARG) != 0
        {
            return Err(Errno::EINVAL);
        }
        let when = is_update.then(|| When::read(sqe.off, flags)).transpose()?;
        let when = when.filter(|_| flags & IORING_TIMEOUT_UPDATE != 0);
        Ok(Removal {
            user_data: sqe.addr,
            when,
            op: match flags & UPDATES {
                UPDATES => Op::LINK_TIMEOUT,
                _ => Op::TIMEOUT,
            },
        })
    }

    pub fn run(&self, ring: &Arc<Ring>) -> Result {
        let is_meant = |request: &Request| request.op() == self.op && !request.is_spent();
        let request = ring
            .find(Some(self.user_data), is_meant)
            .ok_or(Errno::ENOENT)?;
        let Some(when) = self.when else {
            return request.cancel();
        };
        let mut body = request.seize().ok_or(Errno::EALREADY)?;
        let Action::Timeout(timeout) = &mut body.action else {
            unreachable!("a timeout has a time");
        };
        let until = timeout.until();
        match timeout.change(when) {
            Ok(deadline) => {
                if let Some(until) = until {
                    ring.stop_counting(&request, until);
                }
                request.wait_until(body, deadline);
                Ok(0)
            }
            Err(err) => {
                request.put_back(body);
                Err(err)
            }
        }
    }
}

impl Ring {
    /// Calls `request` once there have been `until` results.
    pub(super) fn count_for(&self, request: &Arc<Request>, until: i64) {
        let name = (until, Arc::as_ptr(request) as usize);
        self.counted.lock().insert(name, Arc::downgrade(request));
        self.look_for_listeners();
        // They may have come before it was there.
        fence(Ordering::SeqCst);
        self.end_counted_timeouts();
    }

    pub(super) fn stop_counting(&self, request: &Request, until: i64) {
        let name = (until, core::ptr::from_ref(request) as usize);
        self.counted.lock().remove(&name);
        self.look_for_listeners();
    }

    /// Calls the timeouts that waited for as many results as there are by
    /// now.
    pub(super) fn end_counted_timeouts(&self) {
        let over: Vec<Weak<Request>> = {
            let mut counted = self.counted.lock();
            if counted.is_empty() {
                return;
            }
            let come = self.completions.counted();
            let next = || {
                let first = counted.first_entry()?;
                (first.key().0 <= come).then(|| first.remove())
            };
            core::iter::from_fn(next).collect()
        };
        let over = over.iter().filter_map(Weak::upgrade);
        over.for_each(|request| request.call());
    }

    /// Notes whether [`Ring::announce`] has anyone to look after.
    pub(super) fn look_for_listeners(&self) {
        // Held to the end, so that the last to look decides.
        let counted = self.counted.lock();
        let any = !counted.is_empty() || self.announcer.lock().is_some();
        self.has_listeners.store(any, Ordering::Release);
    }
}
