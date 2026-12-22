//! When each command of a unit ran last, and how it ended.

use super::{Clock, Pid};
use crate::value::Exit;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Run {
    pub pid: Pid,
    pub started: Clock,
    /// At zero while it runs, or if nobody saw its end.
    pub exited: Clock,
    pub exit: Option<Exit>,
}

/// The runs since the unit last started, a few numbers for each command that
/// did run. `P` is the phase that has the command in its list.
#[derive(Debug)]
pub(super) struct Runs<P>(Vec<(P, usize, Run)>);

impl<P> Default for Runs<P> {
    fn default() -> Self {
        Runs(Vec::new())
    }
}

impl<P: Copy + PartialEq> Runs<P> {
    pub fn started(&mut self, phase: P, command: usize, pid: Pid, now: Clock) {
        self.0
            .retain(|(of, index, _)| (*of, *index) != (phase, command));
        let run = Run {
            pid,
            started: now,
            ..Run::default()
        };
        self.0.push((phase, command, run));
    }

    pub fn ended(&mut self, pid: Pid, exit: Exit, now: Clock) {
        let mut open = self.0.iter_mut().map(|(.., run)| run);
        if let Some(run) = open.find(|run| run.pid == pid && run.exit.is_none()) {
            run.exit = Some(exit);
            run.exited = now;
        }
    }

    /// The last run of a command, all zeroes if it has not run.
    pub fn of(&self, phase: P, command: usize) -> Run {
        let mut runs = self.0.iter();
        runs.find(|(of, index, _)| (*of, *index) == (phase, command))
            .map_or(Run::default(), |(.., run)| *run)
    }

    /// Forgets the runs of the phases whose commands are others by now.
    pub fn keep(&mut self, same: impl Fn(P) -> bool) {
        self.0.retain(|(phase, ..)| same(*phase));
    }
}
