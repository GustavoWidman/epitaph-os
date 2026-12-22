//! How long the service manager's loop waits for something to happen.

use crate::value::{Usec, SEC};

/// How many turns may find the same thing due before nobody seems to deal with
/// it. Work that is due at once may take a few, one after the other.
const TURNS: u32 = 16;

/// How long the loop waits then, as waiting less would keep a CPU busy with
/// nothing.
const REST: Usec = SEC / 10;

/// The waits of one loop, of which each turn deals with what is due.
#[derive(Default)]
pub struct Turns {
    /// What was due already when the last turn began to wait.
    overdue: Option<Usec>,
    /// How many turns in a row found that and heard of nothing.
    idle: u32,
}

impl Turns {
    /// How long to wait at `now` for the earliest `deadline`, or `None` for as
    /// long as nothing happens. One that stays due for [`TURNS`] turns no
    /// longer ends the wait at once.
    pub fn wait(&mut self, deadline: Option<Usec>, now: Usec) -> Option<Usec> {
        let overdue = deadline.filter(|&at| at <= now);
        match overdue.is_some() && overdue == self.overdue {
            true => self.idle += 1,
            false => self.idle = 0,
        }
        self.overdue = overdue;
        if self.idle >= TURNS {
            self.idle = TURNS;
            return Some(REST);
        }
        deadline.map(|at| at.saturating_sub(now))
    }

    /// Something happened while the loop waited, so it is not idle.
    pub fn heard(&mut self) {
        self.idle = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waits_until_the_deadline() {
        let mut turns = Turns::default();
        assert_eq!(turns.wait(None, 5 * SEC), None);
        for at in 5..100 {
            assert_eq!(turns.wait(Some((at + 2) * SEC), at * SEC), Some(2 * SEC));
            assert_eq!(turns.wait(Some(at * SEC), at * SEC), Some(0));
        }
    }

    #[test]
    fn a_deadline_that_nobody_deals_with_keeps_no_cpu_busy() {
        let mut turns = Turns::default();
        let at_once = |turns: &mut Turns| {
            let waits = std::iter::from_fn(|| turns.wait(Some(0), 5 * SEC));
            waits.take(1000).take_while(|&wait| wait == 0).count()
        };
        assert_eq!(at_once(&mut turns), TURNS as usize);
        assert_eq!(turns.wait(Some(0), 6 * SEC), Some(REST));
        // It waits for the next thing that is due as ever.
        assert_eq!(turns.wait(Some(7 * SEC), 6 * SEC), Some(SEC));
        assert_eq!(turns.wait(Some(7 * SEC), 7 * SEC), Some(0));
    }

    #[test]
    fn work_that_keeps_coming_does_not_wait() {
        let mut turns = Turns::default();
        for _ in 0..1000 {
            assert_eq!(turns.wait(Some(0), 5 * SEC), Some(0));
            turns.heard();
        }
    }
}
