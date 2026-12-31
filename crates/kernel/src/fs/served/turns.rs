//! Waits for a server, which may take for ever: only the end of the caller ends
//! one before.

use core::pin::pin;

use abi::Errno;
use vfs::{PollHead, WatchPlace};

use super::WRITABLE;
use crate::{
    cgroup::memory,
    poll::Head,
    process::{signal, way, Thread},
    sched,
    sync::SpinLock,
};

type Result<T> = core::result::Result<T, Errno>;

/// Waits until `ready` returns a value, which it looks for again whenever
/// `head` announces something. Only the end of the caller ends the wait, with
/// `EINTR`; a call that must not wait fails with `EAGAIN`, and one that cannot
/// settle the memory it owes before it sleeps with `ENOMEM`.
pub fn wait_killably<T>(head: &Head, mut ready: impl FnMut() -> Option<T>) -> Result<T> {
    if let Some(value) = ready() {
        return Ok(value);
    }
    if sched::may_wait() {
        memory::settle_holding()?;
    }
    wait_owing(head, ready)
}

/// [`wait_killably`] for the server to take changes. That is what lets the
/// pages go, so who cannot make room for what it owes waits all the same.
pub fn wait_for_changes<T>(head: &Head, mut ready: impl FnMut() -> Option<T>) -> Result<T> {
    if let Some(value) = ready() {
        return Ok(value);
    }
    if sched::may_wait() {
        memory::settle_later();
    }
    wait_owing(head, ready)
}

/// [`wait_killably`], whatever the caller owes: for what would be lost if it
/// did not wait.
pub fn wait_owing<T>(head: &Head, ready: impl FnMut() -> Option<T>) -> Result<T> {
    wait(head, false, ready)
}

/// [`wait_killably`] for the answer to something that only reads. The end may
/// also be that the caller [gives way](way) to a rest of all programs.
pub fn wait_or_rest<T>(head: &Head, mut ready: impl FnMut() -> Option<T>) -> Result<T> {
    if let Some(value) = ready() {
        return Ok(value);
    }
    if sched::may_wait() {
        memory::settle_holding()?;
    }
    wait(head, true, ready)
}

fn wait<T>(head: &Head, rests: bool, mut ready: impl FnMut() -> Option<T>) -> Result<T> {
    if let Some(value) = ready() {
        return Ok(value);
    }
    if !sched::may_wait() {
        return Err(Errno::EAGAIN);
    }
    let task = sched::current();
    let gives_up = || {
        task.user()
            .is_some_and(|thread: &Thread| signal::gives_up(thread))
    };
    let place = pin!(WatchPlace::new());
    let place = place.as_ref();
    head.watch(place, task.clone(), WRITABLE);
    let result = loop {
        task.take_woken();
        if let Some(value) = ready() {
            break Ok(value);
        }
        if gives_up() {
            break Err(Errno::EINTR);
        }
        if let Err(error) = way::sleep(&task, rests, || task.is_woken() || gives_up()) {
            break Err(error);
        }
    };
    head.unwatch(place);
    result
}

/// A lock whose waiters sleep and can be killed, for what is held while a
/// server answers. Many hold it together to look, or one alone to change.
pub struct Turns {
    state: SpinLock<State>,
    head: Head,
}

#[derive(Default)]
struct State {
    looking: usize,
    is_changing: bool,
    /// How many wait to change something. Nobody comes to look before them.
    want_change: usize,
}

/// [`Turns`], held.
pub struct Turn<'a> {
    turns: &'a Turns,
    changes: bool,
}

impl Turns {
    pub fn new() -> Turns {
        Turns {
            state: SpinLock::new(State::default()),
            head: Head::new(),
        }
    }

    pub fn look(&self) -> Result<Turn<'_>> {
        wait_killably(&self.head, || {
            let mut state = self.state.lock();
            let is_free = !state.is_changing && state.want_change == 0;
            state.looking += usize::from(is_free);
            is_free.then_some(())
        })?;
        Ok(Turn {
            turns: self,
            changes: false,
        })
    }

    pub fn change(&self) -> Result<Turn<'_>> {
        let take = |waited: bool| {
            let mut state = self.state.lock();
            let is_free = !state.is_changing && state.looking == 0;
            if is_free {
                state.is_changing = true;
                state.want_change -= usize::from(waited);
            }
            is_free.then_some(())
        };
        if take(false).is_none() {
            // Before it keeps others from looking.
            if sched::may_wait() {
                memory::settle_holding()?;
            }
            self.state.lock().want_change += 1;
            if let Err(err) = wait_owing(&self.head, || take(true)) {
                self.state.lock().want_change -= 1;
                self.head.notify_all(WRITABLE);
                return Err(err);
            }
        }
        Ok(Turn {
            turns: self,
            changes: true,
        })
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        {
            let mut state = self.turns.state.lock();
            if self.changes {
                state.is_changing = false;
            } else {
                state.looking -= 1;
            }
        }
        if self.turns.head.is_watched() {
            self.turns.head.notify_all(WRITABLE);
        }
    }
}
