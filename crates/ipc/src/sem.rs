//! Semaphore sets.
//!
//! A `semop` takes all of its operations at once or none. One that has to
//! wait stays with the set, and the change that lets it go on does it then
//! and there, so a semaphore that is zero for a moment lets everyone go who
//! waited for that. Operations with `SEM_UNDO` are remembered for whoever
//! asked, and taken back when they end.

use alloc::{
    collections::{BTreeMap, VecDeque},
    vec,
    vec::Vec,
};

use abi::Errno;

use super::Result;

/// `SEMVMX`: the highest value.
pub const VALUE_MAX: i32 = 32767;
/// `SEMAEM`: the most that is taken back at the end.
const UNDO_MAX: i32 = VALUE_MAX;

/// Whose operations are taken back together.
pub type Owner = u64;

/// `struct sembuf`, with its flags taken apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Op {
    pub semaphore: usize,
    /// Adds this, or waits for zero if it is zero.
    pub change: i32,
    pub nowait: bool,
    pub undo: bool,
}

/// Who operates on a set.
#[derive(Clone, Copy, Debug)]
pub struct Caller {
    pub pid: i32,
    pub owner: Owner,
}

#[derive(Clone, Copy, Default)]
struct Semaphore {
    value: i32,
    /// Who changed it last.
    pid: i32,
}

struct Pending<W> {
    ops: Vec<Op>,
    caller: Caller,
    /// Which of the operations cannot go on.
    blocking: usize,
    waiter: W,
}

/// A set. `W` names a waiter to whoever wakes it.
pub struct Set<W> {
    semaphores: Vec<Semaphore>,
    /// In the order they came.
    pending: VecDeque<Pending<W>>,
    /// What to add for each owner when it ends, per semaphore.
    undo: BTreeMap<Owner, Vec<i32>>,
}

/// Waiters that are done, and how: the caller wakes them.
pub type Finished<W> = Vec<(W, Result<()>)>;

/// How an attempt at a list of operations went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Attempt {
    Done,
    /// The operation with this number in the list has to wait, and nothing
    /// was done.
    Blocked(usize),
}

impl<W: PartialEq> Set<W> {
    pub fn new(count: usize) -> Set<W> {
        Set {
            semaphores: vec![Semaphore::default(); count],
            pending: VecDeque::new(),
            undo: BTreeMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.semaphores.len()
    }

    pub fn is_empty(&self) -> bool {
        self.semaphores.is_empty()
    }

    fn semaphore(&self, number: usize) -> Result<&Semaphore> {
        self.semaphores.get(number).ok_or(Errno::EINVAL)
    }

    pub fn value(&self, number: usize) -> Result<i32> {
        self.semaphore(number).map(|it| it.value)
    }

    pub fn values(&self) -> impl Iterator<Item = i32> + '_ {
        self.semaphores.iter().map(|it| it.value)
    }

    /// Who changed semaphore `number` last.
    pub fn pid(&self, number: usize) -> Result<i32> {
        self.semaphore(number).map(|it| it.pid)
    }

    /// How many wait for semaphore `number` to rise or, with `zero`, to be
    /// zero.
    pub fn waiting(&self, number: usize, zero: bool) -> Result<usize> {
        self.semaphore(number)?;
        let waits = |pending: &&Pending<W>| {
            let op = pending.ops[pending.blocking];
            op.semaphore == number && (op.change == 0) == zero
        };
        Ok(self.pending.iter().filter(waits).count())
    }

    /// Does all of `ops`, if nothing is in the way, and then adds who else
    /// can go on to `finished`. Otherwise the caller may [wait](Set::wait).
    pub fn operate(
        &mut self,
        ops: &[Op],
        caller: Caller,
        finished: &mut Finished<W>,
    ) -> Result<Attempt> {
        if ops.iter().any(|op| op.semaphore >= self.len()) {
            return Err(Errno::EFBIG);
        }
        let attempt = self.attempt(ops, caller)?;
        if attempt == Attempt::Done && changes(ops) {
            self.settle(finished);
        }
        Ok(attempt)
    }

    /// Keeps `ops`, of which number `blocking` has to wait, for `waiter`,
    /// until it is finished or [cancelled](Set::cancel).
    pub fn wait(&mut self, ops: Vec<Op>, caller: Caller, blocking: usize, waiter: W) {
        self.pending.push_back(Pending {
            ops,
            caller,
            blocking,
            waiter,
        });
    }

    /// Takes `waiter` back; false if it is finished already.
    pub fn cancel(&mut self, waiter: &W) -> bool {
        let found = self.pending.iter().position(|it| it.waiter == *waiter);
        found.and_then(|at| self.pending.remove(at)).is_some()
    }

    /// Does all of `ops` or leaves everything as it was.
    fn attempt(&mut self, ops: &[Op], caller: Caller) -> Result<Attempt> {
        let mut outcome = Ok(Attempt::Done);
        let mut done = 0;
        for op in ops {
            let value = self.semaphores[op.semaphore].value;
            let result = value + op.change;
            if op.change == 0 && value != 0 || result < 0 {
                outcome = match op.nowait {
                    true => Err(Errno::EAGAIN),
                    false => Ok(Attempt::Blocked(done)),
                };
                break;
            }
            if result > VALUE_MAX || op.undo && !self.remember(op, caller.owner) {
                outcome = Err(Errno::ERANGE);
                break;
            }
            self.semaphores[op.semaphore].value = result;
            done += 1;
        }
        if done == ops.len() {
            for op in ops {
                self.semaphores[op.semaphore].pid = caller.pid;
            }
            return outcome;
        }
        for op in ops[..done].iter().rev() {
            self.semaphores[op.semaphore].value -= op.change;
            if op.undo {
                let undo = self.undo.get_mut(&caller.owner);
                undo.expect("it was remembered")[op.semaphore] += op.change;
            }
        }
        outcome
    }

    /// Notes that `op` is to be taken back when `owner` ends. Reports
    /// whether there is room for it.
    fn remember(&mut self, op: &Op, owner: Owner) -> bool {
        let count = self.semaphores.len();
        let undo = self.undo.entry(owner).or_insert_with(|| vec![0; count]);
        let undo = &mut undo[op.semaphore];
        let sum = *undo - op.change;
        let fits = (-UNDO_MAX - 1..=UNDO_MAX).contains(&sum);
        if fits {
            *undo = sum;
        }
        fits
    }

    /// Lets everyone go on who can after a change: first those who change
    /// nothing, which may wait for a value the others then take away.
    fn settle(&mut self, finished: &mut Finished<W>) {
        loop {
            self.settle_kind(false, finished);
            if !self.settle_kind(true, finished) {
                return;
            }
        }
    }

    /// Goes over the waiters that change something, or over those that do
    /// not. Stops at and reports the first that changed something.
    fn settle_kind(&mut self, changing: bool, finished: &mut Finished<W>) -> bool {
        let mut at = 0;
        while at < self.pending.len() {
            if changes(&self.pending[at].ops) != changing {
                at += 1;
                continue;
            }
            let ops = core::mem::take(&mut self.pending[at].ops);
            let outcome = match self.attempt(&ops, self.pending[at].caller) {
                Ok(Attempt::Blocked(blocking)) => {
                    let pending = &mut self.pending[at];
                    (pending.ops, pending.blocking) = (ops, blocking);
                    at += 1;
                    continue;
                }
                Ok(Attempt::Done) => Ok(()),
                Err(err) => Err(err),
            };
            let pending = self.pending.remove(at).expect("it is there");
            finished.push((pending.waiter, outcome));
            if changing && outcome.is_ok() {
                return true;
            }
        }
        false
    }

    /// Gives semaphore `number` a value, whatever is to be taken back from
    /// it.
    pub fn set_value(
        &mut self,
        number: usize,
        value: i32,
        pid: i32,
        finished: &mut Finished<W>,
    ) -> Result<()> {
        if !(0..=VALUE_MAX).contains(&value) {
            return Err(Errno::ERANGE);
        }
        let semaphore = self.semaphores.get_mut(number).ok_or(Errno::EINVAL)?;
        *semaphore = Semaphore { value, pid };
        for undo in self.undo.values_mut() {
            undo[number] = 0;
        }
        self.settle(finished);
        Ok(())
    }

    /// Gives every semaphore its value in `values`, of which there is one
    /// for each, and forgets what was to be taken back.
    pub fn set_values(
        &mut self,
        values: &[u16],
        pid: i32,
        finished: &mut Finished<W>,
    ) -> Result<()> {
        if values.iter().any(|&value| i32::from(value) > VALUE_MAX) {
            return Err(Errno::ERANGE);
        }
        for (semaphore, &value) in self.semaphores.iter_mut().zip(values) {
            let value = value.into();
            *semaphore = Semaphore { value, pid };
        }
        self.undo.clear();
        self.settle(finished);
        Ok(())
    }

    /// `caller` ends: takes back what it asked to. A value stays between
    /// zero and the highest, whatever is taken back from it. Reports whether
    /// there was anything.
    pub fn end(&mut self, caller: Caller, finished: &mut Finished<W>) -> bool {
        let Some(undo) = self.undo.remove(&caller.owner) else {
            return false;
        };
        for (semaphore, change) in self.semaphores.iter_mut().zip(undo) {
            if change != 0 {
                semaphore.value = (semaphore.value + change).clamp(0, VALUE_MAX);
                semaphore.pid = caller.pid;
            }
        }
        self.settle(finished);
        true
    }

    /// The set goes away: everyone who waits fails with `EIDRM`.
    pub fn remove(self) -> Finished<W> {
        let pending = self.pending.into_iter();
        pending.map(|it| (it.waiter, Err(Errno::EIDRM))).collect()
    }
}

fn changes(ops: &[Op]) -> bool {
    ops.iter().any(|op| op.change != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: Caller = Caller { pid: 1, owner: 1 };
    const OTHER: Caller = Caller { pid: 2, owner: 2 };

    fn op(semaphore: usize, change: i32) -> Op {
        Op {
            semaphore,
            change,
            nowait: false,
            undo: false,
        }
    }

    fn undone(semaphore: usize, change: i32) -> Op {
        Op {
            undo: true,
            ..op(semaphore, change)
        }
    }

    /// Operates as `caller` with the name `waiter`, and returns whether it
    /// went on at once and who else did.
    fn run(
        set: &mut Set<u32>,
        ops: &[Op],
        caller: Caller,
        waiter: u32,
    ) -> Result<(bool, Vec<u32>)> {
        let mut finished = Vec::new();
        let attempt = set.operate(ops, caller, &mut finished)?;
        if let Attempt::Blocked(blocking) = attempt {
            set.wait(ops.to_vec(), caller, blocking, waiter);
        }
        let finished = finished.into_iter().map(|(waiter, outcome)| {
            outcome.unwrap();
            waiter
        });
        Ok((attempt == Attempt::Done, finished.collect()))
    }

    fn values(set: &Set<u32>) -> Vec<i32> {
        set.values().collect()
    }

    #[test]
    fn operations_happen_all_at_once_or_not_at_all() {
        let mut set = Set::new(3);
        run(&mut set, &[op(0, 2), op(1, 1)], ME, 0).unwrap();
        assert_eq!(values(&set), [2, 1, 0]);
        let mut take = [op(0, -1), undone(1, -1), op(2, -1)];
        take[2].nowait = true;
        assert_eq!(run(&mut set, &take, OTHER, 0), Err(Errno::EAGAIN));
        assert_eq!(values(&set), [2, 1, 0]);
        assert_eq!(set.pid(0), Ok(1), "a failed attempt leaves no trace");
        set.end(OTHER, &mut Vec::new());
        assert_eq!(values(&set), [2, 1, 0]);
        take[2].nowait = false;
        assert_eq!(run(&mut set, &take, OTHER, 7), Ok((false, vec![])));
        assert_eq!(set.waiting(2, false), Ok(1));
        assert_eq!(set.waiting(0, false), Ok(0));
        assert_eq!(run(&mut set, &[op(2, 1)], ME, 0), Ok((true, vec![7])));
        assert_eq!(values(&set), [1, 0, 0]);
        assert_eq!(set.pid(2), Ok(2), "the waiter changed it last");
    }

    #[test]
    fn later_operations_of_a_list_see_the_earlier() {
        let mut set = Set::new(1);
        // The lock of the man page: wait for zero, then take it.
        let lock = [op(0, 0), op(0, 1)];
        assert_eq!(run(&mut set, &lock, ME, 0), Ok((true, vec![])));
        assert_eq!(run(&mut set, &lock, OTHER, 5), Ok((false, vec![])));
        assert_eq!(set.waiting(0, true), Ok(1));
        assert_eq!(run(&mut set, &[op(0, -1)], ME, 0), Ok((true, vec![5])));
        assert_eq!(values(&set), [1]);
        let back = [op(0, 1), op(0, -2), op(0, 0)];
        assert_eq!(run(&mut set, &back, ME, 0), Ok((true, vec![])));
    }

    #[test]
    fn a_zero_that_does_not_last_is_seen() {
        let mut set = Set::new(1);
        run(&mut set, &[op(0, 1)], ME, 0).unwrap();
        run(&mut set, &[op(0, 0), op(0, 3)], ME, 1).unwrap();
        run(&mut set, &[op(0, 0)], ME, 2).unwrap();
        run(&mut set, &[op(0, 0)], ME, 3).unwrap();
        let (done, finished) = run(&mut set, &[op(0, -1)], ME, 0).unwrap();
        assert!(done);
        assert_eq!(finished, [2, 3, 1]);
        assert_eq!(values(&set), [3]);
    }

    #[test]
    fn waiters_go_in_turn_as_far_as_the_value_goes() {
        let mut set = Set::new(1);
        for (waiter, change) in [(1, -2), (2, -1), (3, -1), (4, -5)] {
            run(&mut set, &[op(0, change)], ME, waiter).unwrap();
        }
        assert_eq!(run(&mut set, &[op(0, 1)], ME, 0), Ok((true, vec![2])));
        assert_eq!(run(&mut set, &[op(0, 3)], ME, 0), Ok((true, vec![1, 3])));
        assert!(set.cancel(&4) && !set.cancel(&4));
        assert_eq!(set.waiting(0, false), Ok(0));
        assert_eq!(run(&mut set, &[op(0, 9)], ME, 0), Ok((true, vec![])));
    }

    #[test]
    fn what_was_to_be_undone_is() {
        let mut set = Set::new(2);
        run(&mut set, &[op(0, 5), undone(1, 3)], ME, 0).unwrap();
        run(&mut set, &[undone(0, -2), undone(0, -1)], OTHER, 0).unwrap();
        run(&mut set, &[op(0, -4)], ME, 9).unwrap();
        let mut finished = Vec::new();
        assert!(set.end(OTHER, &mut finished));
        assert_eq!(finished, [(9, Ok(()))]);
        assert_eq!(values(&set), [1, 3]);
        run(&mut set, &[op(1, -2)], OTHER, 0).unwrap();
        assert!(set.end(ME, &mut finished));
        assert_eq!(values(&set), [1, 0], "it does not go below zero");
        assert!(!set.end(ME, &mut finished));
    }

    #[test]
    fn a_new_value_forgets_the_undo() {
        let mut set = Set::new(2);
        let mut finished = Vec::new();
        run(&mut set, &[undone(0, 1), undone(1, 1)], ME, 0).unwrap();
        set.set_value(0, 4, 3, &mut finished).unwrap();
        assert_eq!(set.pid(0), Ok(3));
        set.end(ME, &mut finished);
        assert_eq!(values(&set), [4, 0]);
        run(&mut set, &[undone(0, 1)], ME, 0).unwrap();
        run(&mut set, &[op(1, -7)], OTHER, 8).unwrap();
        set.set_values(&[2, 7], 3, &mut finished).unwrap();
        assert_eq!(finished, [(8, Ok(()))]);
        set.end(ME, &mut finished);
        assert_eq!(values(&set), [2, 0]);
        assert_eq!(
            set.set_value(0, 32768, 3, &mut finished),
            Err(Errno::ERANGE)
        );
        assert_eq!(set.set_value(2, 1, 3, &mut finished), Err(Errno::EINVAL));
        assert_eq!(
            set.set_values(&[0, 40000], 3, &mut finished),
            Err(Errno::ERANGE)
        );
    }

    #[test]
    fn values_and_undo_have_their_bounds() {
        let mut set = Set::new(1);
        run(&mut set, &[op(0, VALUE_MAX)], ME, 0).unwrap();
        assert_eq!(run(&mut set, &[op(0, 1)], ME, 0), Err(Errno::ERANGE));
        run(&mut set, &[undone(0, -VALUE_MAX)], ME, 0).unwrap();
        run(&mut set, &[op(0, 1)], OTHER, 0).unwrap();
        assert_eq!(run(&mut set, &[undone(0, -1)], ME, 0), Err(Errno::ERANGE));
        assert_eq!(values(&set), [1]);
        assert_eq!(run(&mut set, &[op(1, 1)], ME, 0), Err(Errno::EFBIG));
    }

    #[test]
    fn a_waiter_whose_turn_goes_wrong_learns_so() {
        let mut set = Set::new(2);
        run(&mut set, &[op(1, VALUE_MAX)], ME, 0).unwrap();
        run(&mut set, &[op(0, -1), op(1, 1)], OTHER, 6).unwrap();
        let mut finished = Vec::new();
        set.set_value(0, 1, 1, &mut finished).unwrap();
        assert_eq!(finished, [(6, Err(Errno::ERANGE))]);
        assert_eq!(values(&set), [1, VALUE_MAX]);
        run(&mut set, &[op(0, -5)], OTHER, 7).unwrap();
        assert_eq!(set.remove(), [(7, Err(Errno::EIDRM))]);
    }
}
