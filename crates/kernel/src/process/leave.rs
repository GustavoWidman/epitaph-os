//! What the kernel knows of its programs, in the form that the next one reads.

mod call;
mod files;
mod process;
mod shared;
mod thread;

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::{
    sync::atomic::{AtomicU16, Ordering},
    time::Duration,
};

use abi::Errno;
use cred::Cred;
use handover::{
    parts::{self, Clock, Machine, Setting, Space},
    sort_by_key, Bytes, Record,
};
use vfs::{FdTable, FsContext, Path};

use self::shared::Shared;
use super::{
    following, pid,
    rest::{Freeze, GoesOn},
    trace, Mm, Pid, Process, SignalHandlers, Thread,
};
use crate::{
    arch::{CurrentArch, Debug, Registers, UserFrame},
    ipc::sem::Undo,
    kexec::{
        kept::Kept,
        memory::push,
        programs::{refused, Holding},
    },
    mm::user,
    namespace::UtsNs,
    random,
    sched::{self, Task},
    terminal::Terminal,
    time,
};

/// How long a thread may take to fall asleep once it is said to rest.
const PATIENCE: Duration = Duration::from_millis(500);

/// A thread that is to go on.
pub struct Leaving {
    task: Arc<Task>,
    goes_on: GoesOn,
    /// If it does not sleep.
    registers: Option<Box<Registers>>,
}

impl Leaving {
    /// The thread of `task`, which never ran and goes on like this with these
    /// `registers`.
    #[cfg(feature = "ktest")]
    pub fn with(task: Arc<Task>, goes_on: GoesOn, registers: Registers) -> Self {
        Self {
            task,
            goes_on,
            registers: Some(Box::new(registers)),
        }
    }

    fn tid(&self) -> Pid {
        self.task.user().map_or(0, Thread::tid)
    }

    /// What it goes on with. If that is what it had in `clone`, that returns
    /// the number of the child.
    fn registers(self) -> Result<Box<Registers>, Errno> {
        let mut registers = match self.registers {
            Some(registers) => registers,
            None => registers_of(&self.task)?,
        };
        if let GoesOn::WithChild(child) = self.goes_on {
            registers.frame.set_return(child as u64);
        }
        Ok(registers)
    }
}

/// All that are to go on.
#[derive(Default)]
pub struct Everybody {
    /// In the order of their ids, those that ended and that nobody waited for
    /// among them.
    pub processes: Vec<Arc<Process>>,
    /// In any order.
    pub threads: Vec<Leaving>,
}

impl Everybody {
    /// Everybody but `caller` rests, as `freeze` says, and that one goes on
    /// where its call returns 0. Fails if one does not rest any more.
    pub fn at_rest(freeze: &Freeze, caller: &Arc<Task>) -> Result<Self, Errno> {
        let mut all = Self::default();
        let mut last = 0;
        while let Some(process) = following(last) {
            last = process.pid();
            process.with_threads(|threads| {
                threads.iter().try_for_each(|task| {
                    let tid = task.user().map_or(0, Thread::tid);
                    let is_caller = Arc::ptr_eq(task, caller);
                    let leaving = Leaving {
                        task: task.clone(),
                        goes_on: match is_caller {
                            true => GoesOn::ToUser(None),
                            false => freeze.goes_on(tid).ok_or(Errno::EBUSY)?,
                        },
                        registers: is_caller.then(|| own_registers(caller)),
                    };
                    push(&mut all.threads, leaving)
                })
            })?;
            push(&mut all.processes, process)?;
            sched::reschedule_if_needed();
        }
        Ok(all)
    }
}

/// What the threads and processes name, some of it together.
struct Numbers {
    spaces: Shared<Mm>,
    credentials: Shared<Cred>,
    handlers: Shared<SignalHandlers>,
    places: Shared<FsContext>,
    tables: Shared<FdTable>,
    terminals: Shared<Terminal>,
    /// Those of the I/O of threads.
    priorities: Shared<AtomicU16>,
    undos: Shared<Undo>,
}

impl Numbers {
    /// Adds the files and terminals of `all` to `record`, as those of the
    /// terminals are found through the files. Files have their names from
    /// `top`.
    fn of(all: &Everybody, top: &Path, record: &mut Record) -> Result<Self, Errno> {
        let threads = || all.threads.iter().filter_map(|leaving| leaving.task.user());
        let processes = || all.processes.iter();
        let tables = Shared::of(threads().filter_map(Thread::live_files))?;
        let terminals = files::add(&tables, &all.processes, top, record)?;
        let of_threads = threads().map(Thread::own_cred);
        let of_processes = processes().map(|process| process.cred());
        Ok(Self {
            spaces: Shared::of(threads().filter_map(Thread::live_mm))?,
            credentials: Shared::of(of_threads.chain(of_processes))?,
            handlers: Shared::of(processes().map(|process| process.signal_handlers()))?,
            places: Shared::of(threads().filter_map(Thread::live_fs))?,
            tables,
            terminals,
            priorities: Shared::of(
                threads().filter_map(|thread| thread.io_context.get().cloned()),
            )?,
            undos: Shared::of(threads().filter_map(Thread::live_undo))?,
        })
    }
}

/// Who is whose child.
struct Families<'a> {
    /// The place of each child among those of its parent, by the child's id.
    places: Vec<(Pid, u32)>,
    /// In the order of their ids.
    threads: &'a [Leaving],
}

impl<'a> Families<'a> {
    fn of(processes: &[Arc<Process>], threads: &'a [Leaving]) -> Result<Self, Errno> {
        let mut places = Vec::new();
        for process in processes {
            let family = process.family.lock();
            for (place, child) in family.children.iter().enumerate() {
                push(&mut places, (child.pid(), place as u32))?;
            }
        }
        sort_by_key(&mut places, |place| *place);
        Ok(Self { places, threads })
    }

    fn place_of(&self, child: Pid) -> u32 {
        let at = self.places.binary_search_by_key(&child, |(pid, _)| *pid);
        at.map_or(0, |at| self.places[at].1)
    }

    fn thread(&self, tid: Pid) -> Option<&Arc<Task>> {
        let at = self.threads.binary_search_by_key(&tid, Leaving::tid).ok()?;
        Some(&self.threads[at].task)
    }

    /// The thread that made `process`, or 0 if that has ended.
    fn mother_of(&self, process: &Process) -> Pid {
        let mother = process.mother.lock().clone();
        let mother = mother.upgrade();
        let tid = mother.as_ref().and_then(|task| Some(task.user()?.tid()));
        let living = tid.and_then(|tid| self.thread(tid));
        match (living, mother) {
            (Some(living), Some(mother)) if Arc::ptr_eq(living, &mother) => tid.unwrap_or(0),
            _ => 0,
        }
    }

    /// Whether the maker of thread `tid` waits until that runs another program
    /// or ends.
    fn is_behind(&self, tid: Pid) -> bool {
        let thread = self.thread(tid).and_then(|task| task.user());
        thread.is_some_and(|thread| thread.vfork.lock().is_some())
    }
}

/// The record of `all`, on a machine whose names are in `uts` and whose changed
/// settings are these, in which [`super::survey`] found nothing in the way.
pub fn programs(mut all: Everybody, uts: &UtsNs, settings: Vec<Setting>) -> Result<Holding, Errno> {
    let first = all.threads.iter().find_map(|leaving| leaving.task.user());
    let first = first.and_then(Thread::live_fs).ok_or(Errno::ESRCH)?;
    let (top, ..) = first.all();
    drop(first);
    let mut record = machine_only(uts);
    record.settings = settings;
    sort_by_key(&mut all.threads, Leaving::tid);
    let numbers = Numbers::of(&all, &top, &mut record)?;
    for (number, cred) in numbers.credentials.all() {
        push(&mut record.credentials, thread::credentials(number, cred)?)?;
    }
    for (number, actions) in numbers.handlers.all() {
        let handlers = process::handlers(actions)?;
        push(&mut record.handlers, parts::Handlers { number, handlers })?;
    }
    for (number, places) in numbers.places.all() {
        // The survey found the others to be at the top.
        let (_, _, umask) = places.all();
        push(&mut record.places, parts::Places { number, umask })?;
    }
    let families = Families::of(&all.processes, &all.threads)?;
    for process in &all.processes {
        // It reads the timers before it looks for signals. One that runs out
        // meanwhile sends its signal once more under the next kernel, and none
        // gets lost.
        let recorded = process::recorded(process, &numbers, &families)?;
        push(&mut record.processes, recorded)?;
        sched::reschedule_if_needed();
    }
    for leaving in &all.threads {
        let recorded = thread::recorded(leaving, &numbers, |child| families.is_behind(child))?;
        push(&mut record.threads, recorded)?;
        sched::reschedule_if_needed();
    }
    let Everybody { processes, threads } = all;
    for leaving in threads {
        let tid = leaving.tid();
        CurrentArch::record(&*leaving.registers()?, tid, &mut record)?;
        sched::reschedule_if_needed();
    }
    drop(processes);
    memory(numbers.spaces.into_all(), &top, record)
}

/// What the calling thread goes on with when its call returns 0.
fn own_registers(task: &Task) -> Box<Registers> {
    // SAFETY: the thread's own frame stays for as long as its call.
    let mut registers = trace::own_registers(unsafe { &*task.trap_frame() });
    registers.frame.set_return(0);
    registers
}

/// What the thread of `task`, which rests, has in its registers.
fn registers_of(task: &Arc<Task>) -> Result<Box<Registers>, Errno> {
    let thread = task.user().ok_or(Errno::ESRCH)?;
    let asleep = || task.sleeps().then(|| task.switches().voluntary);
    let end = time::now() + PATIENCE;
    while time::now() < end {
        if let Some(before) = asleep() {
            // SAFETY: the caller has the task, and with it the stack that the
            // frame is on. The CPU wrote both before the thread was said to
            // sleep. If it wakes meanwhile, what was read is thrown away.
            let registers = unsafe {
                Registers {
                    frame: task.trap_frame().read_volatile(),
                    context: (*thread.context()).clone(),
                }
            };
            if asleep() == Some(before) {
                return Ok(Box::new(registers));
            }
        }
        sched::yield_now();
    }
    Err(refused(&"a thread that rests does not sleep"))
}

/// Adds the memory of `spaces`, whose files have their names from `top`, to
/// `record`. The number of each is its place, counted from 1.
pub fn memory(spaces: Vec<Arc<Mm>>, top: &Path, mut record: Record) -> Result<Holding, Errno> {
    let mut kept = Kept::default();
    let objects = user::leave::objects(&spaces, top, &mut kept)?;
    for (place, mm) in spaces.iter().enumerate() {
        let space = space(mm, place as u32 + 1, &objects, top, &mut kept)?;
        push(&mut record.spaces, space)?;
    }
    record.objects = objects.into_all();
    Holding::new(record, kept, spaces)
}

fn space(
    mm: &Mm,
    number: u32,
    objects: &user::leave::Objects,
    top: &Path,
    kept: &mut Kept,
) -> Result<Space, Errno> {
    // Without `..`, as whoever adds a field has to see to it here.
    let Mm {
        core,
        barriers,
        // The pages and what maps them.
        space: _,
        // The survey found none, or that it is the first one.
        aio: _,
        owner: _,
        // What follows from the above.
        root: _,
        serial: _,
        has_grown: _,
        threads: _,
    } = mm;
    Ok(Space {
        dumpable: core.dumpable() as u32,
        dump_filter: core.filter().0,
        barriers: barriers.load(Ordering::Relaxed),
        ..user::leave::space(mm, number, objects, top, kept)?
    })
}

/// What a machine without a program leaves, whose names are in `uts`.
#[cfg(feature = "handover")]
pub fn nothing(uts: &UtsNs) -> Result<Holding, Errno> {
    Holding::new(machine_only(uts), Kept::default(), Default::default())
}

/// The record of a machine without a program, whose names are in `uts`.
pub fn machine_only(uts: &UtsNs) -> Record {
    Record {
        machine: machine(uts),
        clock: clock(),
        settings: Default::default(),
        objects: Default::default(),
        spaces: Default::default(),
        runs: Default::default(),
        terminals: Default::default(),
        files: Default::default(),
        credentials: Default::default(),
        handlers: Default::default(),
        places: Default::default(),
        descriptors: Default::default(),
        processes: Default::default(),
        threads: Default::default(),
        x86_registers: Default::default(),
        aarch64_registers: Default::default(),
        disk_filesystems: Default::default(),
    }
}

fn machine(uts: &UtsNs) -> Machine {
    Machine {
        next_pid: pid::last() + 1,
        boot_id: random::boot_id(),
        host_name: Bytes(uts.host.get()),
        domain_name: Bytes(uts.domain.get()),
        random_generation: random::generation(),
    }
}

fn clock() -> Clock {
    let time::Params {
        base_ticks,
        base_nanos,
        nanos_per_tick,
        wall_offset,
    } = time::params();
    let (boot_ticks, boot_nanos_per_tick) = time::raw_params();
    Clock {
        base_ticks,
        base_nanos,
        nanos_per_tick,
        wall_offset,
        boot_ticks,
        boot_nanos_per_tick,
    }
}
