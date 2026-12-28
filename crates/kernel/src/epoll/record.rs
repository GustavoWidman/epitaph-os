//! Epolls in the record of the programs that the next kernel goes on with.
//! There all interests are on the ready list, so whoever waits first looks at
//! each file anew: an edge-triggered interest whose file is ready is told once
//! more, as one is that `EPOLL_CTL_MOD` sets again. Those who wait at an epoll
//! make their calls again.

use alloc::{sync::Arc, vec::Vec};
use core::ops::Bound;

use abi::{EpollEvent, Errno};
use handover::{parts, sort_by_key, Why};
use vfs::{OpenFile, PollEvents, PollHead};

use super::{Epoll, Gate, Interest, Key, Look, State};
use crate::{kexec::memory::push, poll::Head, process::Pid};

/// An interest, and the file that it is in.
pub struct Watched {
    pub descriptor: i32,
    pub file: Arc<OpenFile>,
    events: u32,
    data: u64,
    /// What calls it, by address.
    head: usize,
}

impl Watched {
    /// Whether `head` calls it.
    pub fn hears(&self, head: &Arc<Head>) -> bool {
        self.head == address(&**head)
    }

    pub fn recorded(&self, file: u32, signals_of: Pid) -> parts::Interest {
        parts::Interest {
            descriptor: self.descriptor as u32,
            file,
            events: self.events,
            data: self.data,
            signals_of,
        }
    }
}

fn address<T: ?Sized>(of: &T) -> usize {
    core::ptr::from_ref(of).cast::<()>() as usize
}

impl Epoll {
    pub fn recorded(&self, number: u32) -> parts::Epoll {
        // Without `..`, as whoever adds a field has to see to it here.
        let Self {
            // No call is in it.
            changing: _,
            // The other one has the interest.
            outer: _,
            // What `watched` gives.
            state: _,
            gate,
        } = self;
        let Gate {
            called: _,
            count: _,
            head: _,
            user,
            _rest: _,
        } = &**gate;
        parts::Epoll {
            number,
            user: user.uid(),
        }
    }

    /// All interests, in no order.
    pub fn watched(&self) -> Result<Vec<Watched>, Errno> {
        let look = |interest: &Arc<Interest>, state: &State| {
            // Without `..`, as whoever adds a field has to see to it here.
            let Interest {
                me: _,
                epoll: _,
                gate: _,
                file,
                // The file says it.
                inner: _,
                key: Key { fd, file: _ },
                head,
                // `Look` has these.
                events: _,
                data: _,
                // Whether it may be ready, which the next kernel looks at.
                ready: _,
                called: _,
                is_called: _,
                placed: _,
                stirred: _,
                watch_place: _,
            } = &**interest;
            let look = Look::begin(interest.clone(), state);
            Some(Watched {
                descriptor: *fd,
                file: file.upgrade()?,
                events: look.events,
                data: look.data,
                head: address(&**head),
            })
        };
        let mut all = Vec::new();
        let mut last = Bound::Unbounded;
        while let Some(some) = self.next_interests(&mut last, look) {
            for watched in some {
                push(&mut all, watched)?;
            }
        }
        Ok(all)
    }

    /// The epoll `left`, which watches nothing yet.
    pub fn arrived(left: &parts::Epoll) -> Arc<Self> {
        let parts::Epoll { number: _, user } = *left;
        Self::new(user)
    }

    /// Watches `file` as `left` says, once `head` calls. The epoll was allowed
    /// to before, so nobody asks for limits or how deep it is in others.
    ///
    /// Whether the file is ready is for whoever waits to see, as with some
    /// that depends on who asks, and nobody runs yet.
    pub fn go_on_with(
        self: &Arc<Self>,
        left: &parts::Interest,
        file: &Arc<OpenFile>,
        head: Arc<dyn PollHead>,
    ) -> Result<(), Why> {
        let parts::Interest {
            // It is read below.
            descriptor: _,
            file: _,
            events,
            data,
            // `head` is of that process.
            signals_of: _,
        } = *left;
        let key = Key {
            fd: descriptor(left)?,
            file: Arc::as_ptr(file) as usize,
        };
        let _ = self.gate.user.add(u64::MAX);
        let inner = file.ops_as::<Epoll>();
        let interest = self.insert(key, file, head, EpollEvent { events, data }, inner.as_ref());
        interest.listen();
        if interest.wanted() != PollEvents(0) {
            interest.stir(&mut self.settled());
        }
        Ok(())
    }
}

/// The descriptor that a program gave with `left`.
pub fn descriptor(left: &parts::Interest) -> Result<i32, Why> {
    i32::try_from(left.descriptor).map_err(|_| Why::Value("no such descriptor"))
}

/// `all` with the number of each one's file, in the order that they have in a
/// record.
pub fn in_order(
    all: Vec<Watched>,
    number: impl Fn(&Arc<OpenFile>) -> Result<u32, Errno>,
    signals_of: impl Fn(&Watched) -> Pid,
) -> Result<Vec<parts::Interest>, Errno> {
    let mut interests = Vec::new();
    for watched in all {
        push(
            &mut interests,
            watched.recorded(number(&watched.file)?, signals_of(&watched)),
        )?;
    }
    sort_by_key(&mut interests, |one| (one.descriptor, one.file));
    Ok(interests)
}
