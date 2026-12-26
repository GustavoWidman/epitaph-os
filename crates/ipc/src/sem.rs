//! Semaphore sets.
//!
//! A `semop` takes all of its operations at once or none. One that has to
//! wait stays with the set, and the change that lets it go on does it then
//! and there, so a semaphore that is zero for a moment lets everyone go who
//! waited for that. Operations with `SEM_UNDO` are remembered for whoever
//! asked, and taken back when they end.
//!
//! Who waits after a change is gone over in the order they came, and again
//! from the front once one of them changed something in turn. Thousands may
//! wait, so the walk goes on where it was if that change cannot help those
//! before, and a set can have it done in pieces, between which its owner lets
//! go of its lock.

use alloc::{collections::BTreeMap, vec::Vec};
use core::ops::RangeInclusive;

use abi::Errno;

use super::Result;

/// `SEMVMX`: the highest value.
pub const VALUE_MAX: i32 = 32767;
/// `SEMAEM`: the most that is taken back at the end.
const UNDO_MAX: i32 = VALUE_MAX;
/// What may be added to a semaphore at the end.
const UNDO: RangeInclusive<i32> = -UNDO_MAX - 1..=UNDO_MAX;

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

/// Zero, which nobody has changed yet, by default.
#[derive(Clone, Copy, Default)]
pub struct Semaphore {
    value: i32,
    /// Who changed it last.
    pid: i32,
}

impl Semaphore {
    /// One that `pid` changed last. None if no semaphore has that `value`.
    pub fn new(value: i32, pid: i32) -> Option<Semaphore> {
        (0..=VALUE_MAX)
            .contains(&value)
            .then_some(Semaphore { value, pid })
    }
}

struct Pending<W> {
    ops: Vec<Op>,
    caller: Caller,
    /// Which of the operations cannot go on.
    blocking: usize,
    waiter: W,
}

/// Those who wait, by the number of their arrival.
type Line<W> = BTreeMap<u64, Pending<W>>;

/// A set. `W` names a waiter to whoever wakes it.
pub struct Set<W> {
    values: Values,
    /// Those who wait to change something.
    changing: Line<W>,
    /// Those who only wait for zeros.
    watching: Line<W>,
    /// How many of `changing` have more than one operation.
    lists: usize,
    /// The number of the next to wait.
    next: u64,
    /// Where the walk over those who wait is, after a change.
    walk: Option<Walk>,
    /// How many operations a piece of the walk tries, or a few more.
    piece: usize,
}

/// The semaphores of a set, and what is to be taken back from them.
struct Values {
    semaphores: Vec<Semaphore>,
    /// What to add for each owner when it ends, per semaphore.
    undo: BTreeMap<Owner, Vec<i32>>,
    /// A semaphore was or came to be zero in an attempt since this was unset.
    met_zero: bool,
}

/// A walk over those who wait: first those who only wait for zeros, which
/// others may then take away, and then those who change something, up to the
/// first who can. Everyone the walk is past cannot go on with the values as
/// they are.
struct Walk {
    /// The next of `watching`, unless the walk is past all of them.
    watching: Option<u64>,
    /// The next of `changing`.
    changing: u64,
}

impl Walk {
    const START: Walk = Walk {
        watching: Some(0),
        changing: 0,
    };
}

/// Waiters that are done, and how: the caller wakes them.
pub type Finished<W> = Vec<(W, Result<()>)>;

/// Whether the walk after a change is over. If not, the set is to
/// [go on](Set::go_on) with it before anything else is done with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Settled {
    Yes,
    No,
}

/// How an attempt at a list of operations went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Attempt {
    Done,
    /// The operation with this number in the list has to wait, and nothing
    /// was done.
    Blocked(usize),
}

impl<W: PartialEq> Set<W> {
    /// One of `semaphores`. After a change it tries about `piece` operations
    /// of those who wait, and leaves the others to [`Set::go_on`].
    pub fn in_pieces(semaphores: Vec<Semaphore>, piece: usize) -> Set<W> {
        Set {
            values: Values {
                semaphores,
                undo: BTreeMap::new(),
                met_zero: false,
            },
            changing: Line::new(),
            watching: Line::new(),
            lists: 0,
            next: 0,
            walk: None,
            piece,
        }
    }

    pub fn len(&self) -> usize {
        self.values.semaphores.len()
    }

    pub fn is_empty(&self) -> bool {
        self.values.semaphores.is_empty()
    }

    fn semaphore(&self, number: usize) -> Result<&Semaphore> {
        self.values.semaphores.get(number).ok_or(Errno::EINVAL)
    }

    pub fn value(&self, number: usize) -> Result<i32> {
        self.semaphore(number).map(|it| it.value)
    }

    pub fn values(&self) -> impl Iterator<Item = i32> + '_ {
        self.values.semaphores.iter().map(|it| it.value)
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
        let pending = self.changing.values().chain(self.watching.values());
        Ok(pending.filter(waits).count())
    }

    /// Whether there is room to note what is to be taken back for `owner`.
    /// Once there is, it stays until the owner [ends](Set::end).
    pub fn has_undo(&self, owner: Owner) -> bool {
        self.values.undo.contains_key(&owner)
    }

    /// Gives `owner` that `room`, which is a zero for each semaphore.
    pub fn give_undo(&mut self, owner: Owner, room: Vec<i32>) {
        debug_assert!(room.len() == self.len(), "room for another set");
        self.values.undo.entry(owner).or_insert(room);
    }

    /// Has `change` added to semaphore `number` when `owner` ends, who has room
    /// for that. `ERANGE` for more than can be taken back.
    pub fn set_undo(&mut self, owner: Owner, number: usize, change: i32) -> Result<()> {
        let undo = self.values.undo.get_mut(&owner).ok_or(Errno::ENOMEM)?;
        let undo = undo.get_mut(number).ok_or(Errno::EINVAL)?;
        if !UNDO.contains(&change) {
            return Err(Errno::ERANGE);
        }
        *undo = change;
        Ok(())
    }

    /// Those that [have room](Set::has_undo).
    pub fn owners(&self) -> impl Iterator<Item = Owner> + '_ {
        self.values.undo.keys().copied()
    }

    /// What the end of `owner` adds to each semaphore.
    pub fn undo_of(&self, owner: Owner) -> Option<&[i32]> {
        self.values.undo.get(&owner).map(|undo| &undo[..])
    }

    /// Does all of `ops`, if nothing is in the way, and then adds who else
    /// can go on to `finished`, as far as a piece goes. Otherwise the caller
    /// may [wait](Set::wait). `ENOMEM` if some are to be undone and the owner
    /// [has no room](Set::has_undo) for that.
    pub fn operate(
        &mut self,
        ops: &[Op],
        caller: Caller,
        finished: &mut Finished<W>,
    ) -> Result<Attempt> {
        if ops.iter().any(|op| op.semaphore >= self.len()) {
            return Err(Errno::EFBIG);
        }
        if ops.iter().any(|op| op.undo) && !self.has_undo(caller.owner) {
            return Err(Errno::ENOMEM);
        }
        let attempt = self.values.attempt(ops, caller)?;
        if attempt == Attempt::Done && changes(ops) {
            self.settle(finished);
        }
        Ok(attempt)
    }

    /// Keeps `ops`, of which number `blocking` has to wait, for `waiter`,
    /// until it is finished or [cancelled](Set::cancel).
    pub fn wait(&mut self, ops: Vec<Op>, caller: Caller, blocking: usize, waiter: W) {
        let line = match changes(&ops) {
            true => &mut self.changing,
            false => &mut self.watching,
        };
        self.lists += usize::from(is_list(&ops) && changes(&ops));
        let pending = Pending {
            ops,
            caller,
            blocking,
            waiter,
        };
        line.insert(self.next, pending);
        self.next += 1;
    }

    /// Those who wait, with their operations: whoever is to change something, and
    /// then whoever is not, each in the order in which they came.
    pub fn line(&self) -> impl Iterator<Item = (&W, &[Op])> {
        let all = self.changing.values().chain(self.watching.values());
        all.map(|own| (&own.waiter, &own.ops[..]))
    }

    /// Takes `waiter` back; false if it is finished already.
    pub fn cancel(&mut self, waiter: &W) -> bool {
        let place = |line: &Line<W>| {
            let mut line = line.iter();
            line.find(|(_, it)| it.waiter == *waiter).map(|(&at, _)| at)
        };
        if let Some(at) = place(&self.changing) {
            self.take_changing(at);
            return true;
        }
        let watching = place(&self.watching);
        watching.and_then(|at| self.watching.remove(&at)).is_some()
    }

    fn take_changing(&mut self, at: u64) -> Pending<W> {
        let pending = self.changing.remove(&at).expect("it is there");
        self.lists -= usize::from(is_list(&pending.ops));
        pending
    }

    /// Has everyone go on who can after a change, or as many as a piece of
    /// the walk gets to.
    fn settle(&mut self, finished: &mut Finished<W>) {
        debug_assert!(self.walk.is_none(), "the set was not settled");
        self.walk = Some(Walk::START);
        let _ = self.go_on(finished);
    }

    pub fn is_settled(&self) -> bool {
        self.walk.is_none()
    }

    /// Goes on with the walk after a change for another piece, and adds who
    /// is done to `finished`.
    pub fn go_on(&mut self, finished: &mut Finished<W>) -> Settled {
        let mut left = self.piece;
        while let Some(walk) = &mut self.walk {
            if left == 0 {
                return Settled::No;
            }
            if let Some(from) = walk.watching {
                let Some((&at, pending)) = self.watching.range_mut(from..).next() else {
                    walk.watching = None;
                    continue;
                };
                walk.watching = Some(at + 1);
                left = left.saturating_sub(pending.ops.len());
                if let Some(outcome) = pending.attempt(&mut self.values) {
                    let pending = self.watching.remove(&at).expect("it is there");
                    finished.push((pending.waiter, outcome));
                }
                continue;
            }
            let Some((&at, pending)) = self.changing.range_mut(walk.changing..).next() else {
                self.walk = None;
                break;
            };
            walk.changing = at + 1;
            left = left.saturating_sub(pending.ops.len());
            self.values.met_zero = false;
            let Some(outcome) = pending.attempt(&mut self.values) else {
                continue;
            };
            if outcome.is_ok() {
                walk.watching = self.values.met_zero.then_some(0);
                // A single operation that waited took something away. That
                // helps nobody before it whose only operation does, too.
                if is_list(&pending.ops) || self.lists != 0 {
                    walk.changing = 0;
                }
            }
            let pending = self.take_changing(at);
            finished.push((pending.waiter, outcome));
        }
        Settled::Yes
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
        let semaphore = (self.values.semaphores.get_mut(number)).ok_or(Errno::EINVAL)?;
        *semaphore = Semaphore { value, pid };
        for undo in self.values.undo.values_mut() {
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
        for (semaphore, &value) in self.values.semaphores.iter_mut().zip(values) {
            let value = value.into();
            *semaphore = Semaphore { value, pid };
        }
        for undo in self.values.undo.values_mut() {
            undo.fill(0);
        }
        self.settle(finished);
        Ok(())
    }

    /// `caller` ends: takes back what it asked to. A value stays between
    /// zero and the highest, whatever is taken back from it. Reports whether
    /// there was anything.
    pub fn end(&mut self, caller: Caller, finished: &mut Finished<W>) -> bool {
        let Some(undo) = self.values.undo.remove(&caller.owner) else {
            return false;
        };
        for (semaphore, change) in self.values.semaphores.iter_mut().zip(undo) {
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
        let mut pending = self.changing;
        pending.extend(self.watching);
        let pending = pending.into_values();
        pending.map(|it| (it.waiter, Err(Errno::EIDRM))).collect()
    }
}

impl Values {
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
            self.met_zero |= value == 0 || result == 0;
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
        let undo = self.undo.get_mut(&owner).expect("the owner has room");
        let undo = &mut undo[op.semaphore];
        let sum = *undo - op.change;
        let fits = UNDO.contains(&sum);
        if fits {
            *undo = sum;
        }
        fits
    }
}

impl<W> Pending<W> {
    /// Tries the operations again, and returns how they went unless they
    /// still have to wait.
    fn attempt(&mut self, values: &mut Values) -> Option<Result<()>> {
        match values.attempt(&self.ops, self.caller) {
            Ok(Attempt::Blocked(blocking)) => {
                self.blocking = blocking;
                None
            }
            Ok(Attempt::Done) => Some(Ok(())),
            Err(err) => Some(Err(err)),
        }
    }
}

fn is_list(ops: &[Op]) -> bool {
    ops.len() > 1
}

fn changes(ops: &[Op]) -> bool {
    ops.iter().any(|op| op.change != 0)
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    /// One of `count` semaphores that settles in pieces of `piece` operations.
    fn set_of(count: usize, piece: usize) -> Set<u32> {
        Set::in_pieces(vec![Semaphore::default(); count], piece)
    }

    /// Makes room for what `caller` wants undone in a set with `values`.
    fn make_room(values: &mut Values, ops: &[Op], caller: Caller) {
        if ops.iter().any(|op| op.undo) {
            let count = values.semaphores.len();
            let undo = values.undo.entry(caller.owner);
            undo.or_insert_with(|| vec![0; count]);
        }
    }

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
        make_room(&mut set.values, ops, caller);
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
        let mut set = set_of(3, usize::MAX);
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
        let mut set = set_of(1, usize::MAX);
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
        let mut set = set_of(1, usize::MAX);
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
        let mut set = set_of(1, usize::MAX);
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
        let mut set = set_of(2, usize::MAX);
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
    fn a_set_goes_on_as_another() {
        let mut set = set_of(3, usize::MAX);
        run(&mut set, &[op(0, 5), undone(1, 3)], ME, 0).unwrap();
        run(&mut set, &[undone(0, -2)], OTHER, 0).unwrap();
        let semaphores = (0..set.len()).map(|number| {
            let (value, pid) = (set.value(number).unwrap(), set.pid(number).unwrap());
            Semaphore::new(value, pid).unwrap()
        });
        let mut other: Set<u32> = Set::in_pieces(semaphores.collect(), usize::MAX);
        for owner in set.owners() {
            let undo = set.undo_of(owner).unwrap();
            other.give_undo(owner, vec![0; undo.len()]);
            for (number, change) in undo.iter().enumerate() {
                other.set_undo(owner, number, *change).unwrap();
            }
        }
        for set in [&mut set, &mut other] {
            assert_eq!((values(set), set.pid(0)), (vec![3, 3, 0], Ok(OTHER.pid)));
            let mut finished = Vec::new();
            assert!(set.end(OTHER, &mut finished) && set.end(ME, &mut finished));
            assert_eq!(values(set), [5, 0, 0]);
            assert_eq!(set.owners().count(), 0);
        }
    }

    #[test]
    fn a_line_goes_on_as_another() {
        let mut set = set_of(3, usize::MAX);
        run(&mut set, &[op(0, 1)], ME, 0).unwrap();
        let lists: [&[Op]; 5] = [
            &[op(1, -1), op(2, 1)],
            &[op(0, 0)],
            &[op(1, -1), op(2, 2)],
            &[op(0, 0), op(2, 0)],
            &[op(0, 0), op(1, 1)],
        ];
        for (waiter, ops) in (1..).zip(lists) {
            assert_eq!(run(&mut set, ops, ME, waiter), Ok((false, vec![])));
        }
        let mut other = set_of(3, usize::MAX);
        run(&mut other, &[op(0, 1)], ME, 0).unwrap();
        for (waiter, ops) in set.line() {
            assert_eq!(run(&mut other, ops, ME, *waiter), Ok((false, vec![])));
        }
        for set in [&mut set, &mut other] {
            let line: Vec<_> = set.line().map(|(waiter, _)| *waiter).collect();
            assert_eq!(line, [1, 3, 5, 2, 4]);
            let mut finished = Vec::new();
            set.set_value(0, 0, OTHER.pid, &mut finished).unwrap();
            let order: Vec<_> = finished.iter().map(|(waiter, _)| *waiter).collect();
            assert_eq!(order, [2, 4, 5, 1]);
            assert_eq!(values(set), [0, 0, 1]);
        }
    }

    #[test]
    fn what_goes_on_has_its_bounds_too() {
        assert!(Semaphore::new(VALUE_MAX, 0).is_some());
        assert!(Semaphore::new(VALUE_MAX + 1, 0).is_none() && Semaphore::new(-1, 0).is_none());
        let mut set = set_of(1, usize::MAX);
        assert_eq!(set.set_undo(1, 0, 1), Err(Errno::ENOMEM));
        set.give_undo(1, vec![0]);
        assert_eq!(set.set_undo(1, 1, 1), Err(Errno::EINVAL));
        assert_eq!(set.set_undo(1, 0, UNDO.end() + 1), Err(Errno::ERANGE));
        assert_eq!(set.set_undo(1, 0, *UNDO.start()), Ok(()));
    }

    #[test]
    fn a_new_value_forgets_the_undo() {
        let mut set = set_of(2, usize::MAX);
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
        let mut set = set_of(1, usize::MAX);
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
        let mut set = set_of(2, usize::MAX);
        run(&mut set, &[op(1, VALUE_MAX)], ME, 0).unwrap();
        run(&mut set, &[op(0, -1), op(1, 1)], OTHER, 6).unwrap();
        let mut finished = Vec::new();
        set.set_value(0, 1, 1, &mut finished).unwrap();
        assert_eq!(finished, [(6, Err(Errno::ERANGE))]);
        assert_eq!(values(&set), [1, VALUE_MAX]);
        run(&mut set, &[op(0, -5)], OTHER, 7).unwrap();
        assert_eq!(set.remove(), [(7, Err(Errno::EIDRM))]);
    }

    /// A set that goes over everyone who waits from the front again after
    /// each change, which is what the walk of [`Set`] has to come to.
    struct Model {
        values: Values,
        pending: Vec<Pending<u32>>,
    }

    impl Model {
        fn operate(&mut self, ops: &[Op], caller: Caller, waiter: u32) -> Result<Finished<u32>> {
            match self.values.attempt(ops, caller)? {
                Attempt::Done => Ok(self.settle()),
                Attempt::Blocked(blocking) => {
                    self.pending.push(Pending {
                        ops: ops.to_vec(),
                        caller,
                        blocking,
                        waiter,
                    });
                    Ok(Vec::new())
                }
            }
        }

        fn settle(&mut self) -> Finished<u32> {
            let mut finished = Vec::new();
            loop {
                self.pass(false, &mut finished);
                if !self.pass(true, &mut finished) {
                    return finished;
                }
            }
        }

        /// Goes over those who change something, up to the first who can, or
        /// over all who do not. Reports whether something changed.
        fn pass(&mut self, changing: bool, finished: &mut Finished<u32>) -> bool {
            let mut at = 0;
            while at < self.pending.len() {
                let pending = &mut self.pending[at];
                let outcome = match changes(&pending.ops) == changing {
                    true => pending.attempt(&mut self.values),
                    false => None,
                };
                let Some(outcome) = outcome else {
                    at += 1;
                    continue;
                };
                finished.push((self.pending.remove(at).waiter, outcome));
                if changing && outcome.is_ok() {
                    return true;
                }
            }
            false
        }

        fn waiting(&self, number: usize, zero: bool) -> usize {
            let blocking = self.pending.iter().map(|it| it.ops[it.blocking]);
            blocking
                .filter(|op| op.semaphore == number && (op.change == 0) == zero)
                .count()
        }
    }

    /// Numbers that look random.
    struct Random(u64);

    impl Random {
        fn below(&mut self, end: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 16) % end
        }

        fn op(&mut self, semaphores: usize) -> Op {
            Op {
                semaphore: self.below(semaphores as u64) as usize,
                change: match self.below(8) {
                    0..=1 => 0,
                    2..=5 => -1 - self.below(3) as i32,
                    _ => 1 + self.below(3) as i32,
                },
                nowait: self.below(12) == 0,
                undo: self.below(4) == 0,
            }
        }
    }

    /// Does what `seed` says with a set that settles in pieces of `piece`
    /// operations and with the model, whose waiters have up to `longest`
    /// operations.
    fn compare(seed: u64, piece: usize, longest: u64) -> usize {
        const SEMAPHORES: usize = 3;
        let mut random = Random(seed);
        let mut set = set_of(SEMAPHORES, piece);
        let mut model = Model {
            values: set_of(SEMAPHORES, piece).values,
            pending: Vec::new(),
        };
        let mut done = 0;
        for waiter in 0..120 {
            let caller = Caller {
                pid: waiter as i32 + 1,
                owner: random.below(4),
            };
            let mut finished = Vec::new();
            let number = random.below(SEMAPHORES as u64) as usize;
            let expected = match random.below(20) {
                0 => {
                    let value = random.below(9) as i32;
                    let set = set.set_value(number, value, caller.pid, &mut finished);
                    set.unwrap();
                    let pid = caller.pid;
                    model.values.semaphores[number] = Semaphore { value, pid };
                    let undo = model.values.undo.values_mut();
                    undo.for_each(|undo| undo[number] = 0);
                    model.settle()
                }
                1 => {
                    // An owner ends after its last operation did.
                    let waits = model.pending.iter();
                    let waits = waits.into_iter().any(|it| it.caller.owner == caller.owner);
                    let caller = Caller {
                        owner: if waits { Owner::MAX } else { caller.owner },
                        ..caller
                    };
                    let had = set.end(caller, &mut finished);
                    let undo = model.values.undo.remove(&caller.owner);
                    assert_eq!(had, undo.is_some());
                    for (at, change) in undo.into_iter().flatten().enumerate() {
                        if change != 0 {
                            let semaphore = &mut model.values.semaphores[at];
                            let value = (semaphore.value + change).clamp(0, VALUE_MAX);
                            let pid = caller.pid;
                            *semaphore = Semaphore { value, pid };
                        }
                    }
                    match had {
                        true => model.settle(),
                        false => Vec::new(),
                    }
                }
                2 => {
                    let waiter = random.below(waiter.max(1).into()) as u32;
                    let place = model.pending.iter().position(|it| it.waiter == waiter);
                    assert_eq!(set.cancel(&waiter), place.is_some());
                    place.map(|place| model.pending.remove(place));
                    Vec::new()
                }
                _ => {
                    let count = 1 + random.below(longest);
                    let ops: Vec<_> = (0..count).map(|_| random.op(SEMAPHORES)).collect();
                    make_room(&mut set.values, &ops, caller);
                    make_room(&mut model.values, &ops, caller);
                    let attempt = set.operate(&ops, caller, &mut finished);
                    if let Ok(Attempt::Blocked(blocking)) = attempt {
                        set.wait(ops.clone(), caller, blocking, waiter);
                    }
                    let expected = model.operate(&ops, caller, waiter);
                    assert_eq!(attempt.err(), expected.as_ref().err().copied());
                    expected.unwrap_or_default()
                }
            };
            while set.go_on(&mut finished) == Settled::No {}
            assert_eq!(finished, expected, "seed {seed}, step {waiter}");
            done += finished.len();
            for number in 0..SEMAPHORES {
                let theirs = model.values.semaphores[number];
                assert_eq!(set.value(number), Ok(theirs.value));
                assert_eq!(set.pid(number), Ok(theirs.pid));
                for zero in [false, true] {
                    assert_eq!(set.waiting(number, zero), Ok(model.waiting(number, zero)));
                }
            }
        }
        done
    }

    #[test]
    fn waiters_go_on_as_if_each_change_began_from_the_front() {
        let mut done = 0;
        for seed in 1..3000 {
            for piece in [1, 5, usize::MAX] {
                done += compare(seed, piece, 1) + compare(seed, piece, 4);
            }
        }
        assert!(done > 100_000, "only {done} waiters went on");
    }

    #[test]
    fn those_a_change_cannot_help_are_passed_once() {
        const EACH: u32 = 1000;
        let mut set = set_of(2, 1);
        for waiter in 0..2 * EACH {
            let ops = [op((waiter / EACH) as usize, -1)];
            run(&mut set, &ops, ME, waiter).unwrap();
        }
        let mut finished = Vec::new();
        set.set_value(1, EACH as i32, 1, &mut finished).unwrap();
        let mut pieces = 1;
        while set.go_on(&mut finished) == Settled::No {
            pieces += 1;
        }
        let finished: Vec<_> = finished.into_iter().map(|(waiter, _)| waiter).collect();
        assert!(finished.into_iter().eq(EACH..2 * EACH));
        assert!(pieces <= 2 * EACH + 2, "{pieces} operations tried");
    }
}
