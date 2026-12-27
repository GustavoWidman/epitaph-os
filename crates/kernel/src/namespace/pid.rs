//! Pid namespaces: which processes its members can name, and by which
//! numbers.
//!
//! In the kernel an id is the one of the initial namespace. A process has
//! that and a number in each namespace below it down to its own, and a
//! system call turns the numbers it takes and shows into ids and back, for
//! which the initial namespace needs no table; see [`pids::Numbers`].

use alloc::{
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    any::Any,
    sync::atomic::{AtomicU32, Ordering},
};

use abi::{Errno, Signal};
use cred::{Cred, NsKind, UserNs};
use handover::parts;
use pids::{Numbers, Pid, State, REAPER};
use vfs::Dev;

use super::Origin;
use crate::{fs, kexec::memory::gather, process::Process, sync::IrqSpinLock};

/// The device number of the initial namespace's procfs.
const PROC_DEV: Dev = Dev::new(0, 3);
/// How deep one may be below the initial one.
const MAX_LEVEL: usize = 32;

// The next kernel reads no more of either.
const _: () = assert!(pids::MAX == parts::MOST_NUMBERS && MAX_LEVEL == parts::DEEPEST_NUMBERS);

/// A pid namespace. `None` is the initial one.
#[derive(Clone, Default)]
pub struct PidNs(Option<Arc<Nested>>);

struct Nested {
    parent: PidNs,
    /// How many are above it.
    level: usize,
    origin: Origin,
    /// The device number of its procfs.
    proc_dev: Dev,
    numbers: IrqSpinLock<Numbers>,
    /// The process that takes the orphans, once there is one.
    reaper: IrqSpinLock<Weak<Process>>,
    /// The signal that `reboot` had it end with, or 0.
    reboot: AtomicU32,
}

impl PartialEq for PidNs {
    fn eq(&self, other: &PidNs) -> bool {
        match (&self.0, &other.0) {
            (None, None) => true,
            (Some(one), Some(other)) => Arc::ptr_eq(one, other),
            _ => false,
        }
    }
}

impl PidNs {
    pub const INITIAL: PidNs = PidNs(None);

    /// A new namespace below this one, which is the caller's, for a thread
    /// with `cred`. `ENOSPC` past the depth or the number its user may have.
    pub fn nest(&self, cred: &Cred) -> Result<PidNs, Errno> {
        if self.level() == MAX_LEVEL {
            return Err(Errno::ENOSPC);
        }
        if !cred.user_ns.is_within(self.owner()) {
            return Err(Errno::EINVAL);
        }
        Ok(PidNs(Some(Arc::new(Nested {
            parent: self.clone(),
            level: self.level() + 1,
            origin: Origin::new(NsKind::Pid, cred)?,
            proc_dev: fs::next_dev(),
            numbers: IrqSpinLock::new(Numbers::new()),
            reaper: IrqSpinLock::new(Weak::new()),
            reboot: AtomicU32::new(0),
        }))))
    }

    /// The one that the last kernel `left` with these `numbers`, below
    /// `parent`, which belongs to `owner`. Nobody holds a number yet, and it
    /// has no reaper. None for numbers that do not fit together.
    pub fn arrived(
        left: &parts::Namespace,
        numbers: &parts::Numbers,
        parent: PidNs,
        owner: UserNs,
    ) -> Option<PidNs> {
        // Without `..`, as whoever adds a field has to see to it here.
        let parts::Numbers {
            parent: _,
            device,
            next,
            has_started,
            is_closed,
            reboot,
            all,
        } = numbers;
        let state = State {
            next: *next,
            started: *has_started,
            closed: *is_closed,
        };
        Some(PidNs(Some(Arc::new(Nested {
            level: parent.level() + 1,
            parent,
            origin: Origin::arrived(NsKind::Pid, left, owner),
            proc_dev: Dev::decode(*device),
            numbers: IrqSpinLock::new(Numbers::of(state, all.iter().copied())?),
            reaper: IrqSpinLock::new(Weak::new()),
            reboot: AtomicU32::new(*reboot),
        }))))
    }

    /// The numbers of a nested one for the next kernel, which knows that above
    /// it as `parent`.
    pub fn recorded(&self, parent: u32) -> Result<parts::Numbers, Errno> {
        let ns = self.0.as_ref().ok_or(Errno::EINVAL)?;
        // Without `..`, as whoever adds a field has to see to it here.
        let Nested {
            parent: _,
            // Follows from the parents.
            level: _,
            // The record has it for a namespace of any kind.
            origin: _,
            proc_dev,
            numbers,
            // Who has the first number.
            reaper: _,
            reboot,
        } = &**ns;
        let mut all = Vec::new();
        gather(&mut all, |take| {
            numbers.lock().all().for_each(|own| take(&own));
        })?;
        let State {
            next,
            started,
            closed,
        } = numbers.lock().state();
        Ok(parts::Numbers {
            parent,
            device: proc_dev.encode(),
            next,
            has_started: started,
            is_closed: closed,
            reboot: reboot.load(Ordering::Relaxed),
            all,
        })
    }

    /// Whether each number is held as often as its id is in `held`, which is in
    /// order. Ids that have none may be in there.
    pub fn is_held_by(&self, held: &[Pid]) -> bool {
        self.0
            .as_ref()
            .is_none_or(|ns| ns.numbers.lock().are_held_by(held))
    }

    #[inline]
    pub fn is_initial(&self) -> bool {
        self.0.is_none()
    }

    pub fn level(&self) -> usize {
        self.0.as_ref().map_or(0, |ns| ns.level)
    }

    pub fn inode(&self) -> u64 {
        self.0
            .as_ref()
            .map_or(super::INITIAL_PID, |ns| ns.origin.inode)
    }

    /// The device number of every procfs that shows this namespace.
    pub fn proc_dev(&self) -> Dev {
        self.0.as_ref().map_or(PROC_DEV, |ns| ns.proc_dev)
    }

    pub fn owner(&self) -> &UserNs {
        let origin = self.origin();
        origin.map_or(&UserNs::INITIAL, |origin| &origin.owner)
    }

    /// That of a nested one.
    pub fn origin(&self) -> Option<&Origin> {
        self.0.as_ref().map(|ns| &ns.origin)
    }

    pub fn parent(&self) -> Option<&PidNs> {
        self.0.as_ref().map(|ns| &ns.parent)
    }

    /// This namespace and those above it, but for the initial one.
    fn nested(&self) -> impl Iterator<Item = &Nested> {
        core::iter::successors(self.0.as_deref(), |ns| ns.parent.0.as_deref())
    }

    /// The same, for who asks about each.
    pub fn upward(&self) -> impl Iterator<Item = &PidNs> {
        let up = core::iter::successors(Some(self), |ns| ns.parent());
        up.take_while(|ns| !ns.is_initial())
    }

    /// Whether it is `other` or below it, so that those in `other` can name
    /// its members.
    pub fn is_within(&self, other: &PidNs) -> bool {
        match &other.0 {
            None => true,
            Some(other) => self.nested().any(|ns| core::ptr::eq(ns, &**other)),
        }
    }

    /// This namespace and those above it that are within `top`, from the top
    /// one down. None when this one is not.
    pub fn down_from(&self, top: &PidNs) -> Vec<PidNs> {
        if !self.is_within(top) {
            return Vec::new();
        }
        let up = core::iter::successors(Some(self), |ns| ns.parent());
        let mut path: Vec<PidNs> = up
            .take_while(|ns| ns.level() >= top.level())
            .cloned()
            .collect();
        path.reverse();
        path
    }

    /// The numbers of `pid`, which a member of this namespace has for its
    /// own id, its group's or its session's, from `top` down to here: one 0
    /// when those in `top` cannot name the member.
    pub fn numbers_from(&self, top: &PidNs, pid: Pid) -> Vec<Pid> {
        match &*self.down_from(top) {
            [] => alloc::vec![0],
            path => path.iter().map(|ns| ns.shown(pid)).collect(),
        }
    }

    /// The number its members have for `pid`, if they can name it.
    pub fn number(&self, pid: Pid) -> Option<Pid> {
        match &self.0 {
            None => Some(pid),
            Some(ns) => ns.numbers.lock().number(pid),
        }
    }

    /// The number its members see for `pid`: 0 for one they cannot name.
    pub fn shown(&self, pid: Pid) -> Pid {
        self.number(pid).unwrap_or(0)
    }

    /// The id its members call `number`.
    pub fn id(&self, number: Pid) -> Option<Pid> {
        match &self.0 {
            None => Some(number),
            Some(ns) => ns.numbers.lock().id(number),
        }
    }

    /// The number given out last.
    pub fn last(&self) -> Option<Pid> {
        self.0.as_ref().map(|ns| ns.numbers.lock().last())
    }

    /// Has the next process get the first free number after `last`.
    pub fn set_last(&self, last: Pid) {
        match &self.0 {
            None => drop(crate::process::pid::set_next(last + 1)),
            Some(ns) => ns.numbers.lock().set_last(last),
        }
    }

    /// Gives `pid`, which is new, its numbers here and above, held once.
    /// `wanted` has those asked for, from this namespace up, each of which
    /// takes `CAP_CHECKPOINT_RESTORE` there.
    pub fn enter(&self, pid: Pid, wanted: &[Pid]) -> Result<Identity, Errno> {
        let mut numbers = Vec::with_capacity(self.level());
        for (index, ns) in self.nested().enumerate() {
            let number = ns.numbers.lock().enter(pid, wanted.get(index).copied());
            match number {
                Ok(number) => numbers.push(number),
                Err(err) => {
                    for ns in self.nested().take(index) {
                        ns.numbers.lock().let_go(pid);
                    }
                    return Err(err);
                }
            }
        }
        Ok(self.named(pid, numbers))
    }

    /// Who `pid` is, with `numbers` from here up.
    fn named(&self, pid: Pid, mut numbers: Vec<Pid>) -> Identity {
        numbers.reverse();
        self.identity_with(pid, numbers)
    }

    /// Who `pid`, a member, is.
    pub fn identity(&self, pid: Pid) -> Identity {
        let numbers = self.nested().map(|ns| ns.numbers.lock().number(pid));
        self.named(pid, numbers.map(|number| number.unwrap_or(0)).collect())
    }

    /// Who `pid` was, a member with these `numbers`, its own last.
    pub fn identity_with(&self, pid: Pid, numbers: Vec<Pid>) -> Identity {
        let ns = self.clone();
        let nested = !self.is_initial();
        Identity {
            pid,
            names: nested.then(|| Arc::new(Names { ns, numbers })),
        }
    }

    /// Keeps the numbers of `pid` in use: a member has it for its own id,
    /// its group's or its session's.
    pub fn hold(&self, pid: Pid) {
        for ns in self.nested() {
            ns.numbers.lock().hold(pid);
        }
    }

    /// Takes back one [`PidNs::hold`].
    pub fn let_go(&self, pid: Pid) {
        for ns in self.nested() {
            let closed = {
                let mut numbers = ns.numbers.lock();
                numbers.let_go(pid);
                numbers.is_closed()
            };
            // Who waits for everybody to go looks again.
            if closed {
                let reaper = ns.reaper.lock().upgrade();
                if let Some(reaper) = reaper {
                    reaper.look_after_children();
                }
            }
        }
    }

    /// The process that takes the orphans of a nested one.
    pub fn reaper(&self) -> Option<Arc<Process>> {
        self.0.as_ref()?.reaper.lock().upgrade()
    }

    /// Makes `process` the one that takes the orphans. From then on others
    /// may enter.
    pub fn set_reaper(&self, process: &Arc<Process>) {
        if let Some(ns) = &self.0 {
            *ns.reaper.lock() = Arc::downgrade(process);
            ns.numbers.lock().start();
        }
    }

    /// Lets nobody in any more, as its reaper ends.
    pub fn close(&self) {
        if let Some(ns) = &self.0 {
            ns.numbers.lock().close();
        }
    }

    pub fn is_closed(&self) -> bool {
        self.nested().any(|ns| ns.numbers.lock().is_closed())
    }

    /// Whether every number in use is that of one of `pids`.
    pub fn holds_only(&self, pids: &[Pid]) -> bool {
        self.0
            .as_ref()
            .is_none_or(|ns| ns.numbers.lock().ids().all(|id| pids.contains(&id)))
    }

    /// The signal it says it was rebooted with, if it was.
    pub fn reboot_signal(&self) -> Option<Signal> {
        let signal = self.0.as_ref()?.reboot.load(Ordering::Relaxed);
        (signal != 0).then_some(Signal(signal))
    }

    pub fn set_reboot_signal(&self, signal: Signal) {
        if let Some(ns) = &self.0 {
            ns.reboot.store(signal.0, Ordering::Relaxed);
        }
    }
}

/// Who a process is in every namespace that can name it. It goes on telling
/// that once the process is gone and others have its numbers.
#[derive(Clone)]
pub struct Identity {
    pid: Pid,
    /// Those below the initial namespace, for a process that is in one.
    names: Option<Arc<Names>>,
}

/// Who a process is below the initial namespace.
#[derive(PartialEq)]
struct Names {
    ns: PidNs,
    /// The number in each namespace from the top one down, its own last.
    numbers: Vec<Pid>,
}

impl PartialEq for Identity {
    fn eq(&self, other: &Identity) -> bool {
        self.pid == other.pid && self.names == other.names
    }
}

impl Identity {
    /// The one of `pid` in the initial namespace.
    pub fn of_host(pid: Pid) -> Identity {
        Identity {
            pid,
            ..Identity::NOBODY
        }
    }

    /// The one of `pid` with the `names` that [`Identity::names`] gave.
    pub fn with_names(pid: Pid, names: Option<Arc<dyn Any + Send + Sync>>) -> Identity {
        let names = names.and_then(|names| names.downcast().ok());
        Identity { pid, names }
    }

    /// What names it below the initial namespace, for who keeps it without
    /// knowing it, and the memory that takes.
    pub fn names(&self) -> Option<(Arc<dyn Any + Send + Sync>, usize)> {
        let names = self.names.clone()?;
        let counts = 2 * size_of::<usize>();
        let size = counts + size_of::<Names>() + size_of_val(&names.numbers[..]);
        Some((names, size))
    }

    /// Nobody, whom every namespace shows as 0.
    pub const NOBODY: Identity = Identity {
        pid: 0,
        names: None,
    };

    /// The id in the initial namespace.
    #[inline]
    pub fn pid(&self) -> Pid {
        self.pid
    }

    /// The namespace the process is in.
    #[inline]
    pub fn ns(&self) -> &PidNs {
        let names = self.names.as_ref();
        names.map_or(&PidNs::INITIAL, |names| &names.ns)
    }

    /// The number in its own namespace.
    #[inline]
    pub fn own(&self) -> Pid {
        match &self.names {
            None => self.pid,
            Some(names) => names.numbers[names.numbers.len() - 1],
        }
    }

    /// The number the members of `ns` see: 0 if they cannot name it.
    pub fn shown(&self, ns: &PidNs) -> Pid {
        match &self.names {
            _ if ns.is_initial() => self.pid,
            Some(names) if names.ns.is_within(ns) => names.numbers[ns.level() - 1],
            _ => 0,
        }
    }

    /// The number in each namespace below the initial one, its own last.
    pub fn numbers(&self) -> &[Pid] {
        self.names.as_ref().map_or(&[], |names| &names.numbers)
    }

    /// Whether it is the first process of a nested namespace.
    pub fn is_reaper(&self) -> bool {
        self.names.is_some() && self.own() == REAPER
    }
}
