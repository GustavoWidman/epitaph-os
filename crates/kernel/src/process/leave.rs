//! What the kernel knows of its programs, in the form that the next one reads.

pub mod ahead;
mod call;
pub mod confine;
pub mod files;
mod process;
pub mod shared;
mod thread;
pub mod views;

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::{
    sync::atomic::{AtomicU16, Ordering},
    time::Duration,
};

use abi::Errno;
use cred::{record::Leaving as UserNamespaces, Cred};
use handover::{
    parts::{self, LowerDisk, Machine, Place, Setting, Space},
    sort_by_key, Bytes, Record,
};
use vfs::{places::Held, FdTable, FsContext, MountNs, OpenFile};

use self::{confine::Domains, shared::Shared, views::Views};
use super::{
    cred::LAST_SESSION,
    following, pid,
    rest::{Freeze, GoesOn},
    seccomp, signal,
    timers::record::Sent,
    trace, translator, Mm, Pid, Process, SignalHandlers, Thread, NEXT_SERIAL,
};
use crate::{
    aio,
    arch::{CurrentArch, Debug, Registers, User, UserFrame},
    block::{loop_device, mapper, settings::recorded as disk_settings, stack, zram},
    cgroup, eventfd,
    fs::{
        autofs, nameless,
        places::{Filesystems, Places},
        rest::Parts,
    },
    inet::tcp,
    ipc::{
        mqueue,
        record::{self as ipc_record, Segments},
        sem::Undo,
    },
    kexec::{
        kept::Kept,
        memory::{boxed, gather, list_of, make_room, push},
        programs::{refused, Holding},
    },
    mm::{swap::record::Leaving as InSwap, user},
    namespace::{self, UtsNs},
    netdev::packet,
    pci::recorded as pci_functions,
    pidfd::Target,
    random,
    sched::{self, Task},
    syscall,
    syscall::bpf,
    terminal::{vt::record as consoles, Terminal},
    time::{self, wall},
    uring,
};

/// How long a thread may take to fall asleep once it is said to rest.
const PATIENCE: Duration = Duration::from_millis(500);

/// A thread that is to go on.
pub struct Leaving {
    task: Arc<Task>,
    goes_on: GoesOn,
    /// Those of one that does not sleep, and none of any other.
    registers: Vec<Registers>,
}

impl Leaving {
    /// The thread of `task`, which never ran and goes on like this with these
    /// `registers`.
    #[cfg(feature = "ktest")]
    pub fn with(task: Arc<Task>, goes_on: GoesOn, registers: Registers) -> Self {
        Self {
            task,
            goes_on,
            registers: Vec::from([registers]),
        }
    }

    fn tid(&self) -> Pid {
        self.task.user().map_or(0, Thread::tid)
    }

    /// What it goes on with, in `room` for the registers of one thread unless
    /// they are here. If that is what it had in a call that does not go on,
    /// that returns what it would have: `clone` the number of the child.
    fn registers<'a>(&'a mut self, room: &'a mut Vec<Registers>) -> Result<&'a Registers, Errno> {
        let own = match self.registers.is_empty() {
            true => {
                room.clear();
                read_registers(&self.task, room)?;
                room
            }
            false => &mut self.registers,
        };
        let registers = own.last_mut().ok_or(Errno::ESRCH)?;
        match self.goes_on {
            GoesOn::ToUser(_) => {}
            GoesOn::WithChild(child) => registers.frame.set_return(child as u64),
            GoesOn::InCall(result) => registers.frame.set_return(result),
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
            signal::finish_stop(&process);
            process.with_threads(|threads| {
                threads.iter().try_for_each(|task| {
                    let tid = task.user().map_or(0, Thread::tid);
                    let is_caller = Arc::ptr_eq(task, caller);
                    let mut registers = Vec::new();
                    if is_caller {
                        push(&mut registers, own_registers(caller))?;
                    }
                    let leaving = Leaving {
                        task: task.clone(),
                        goes_on: match is_caller {
                            true => GoesOn::ToUser(None),
                            false => freeze.goes_on(tid).ok_or(Errno::EBUSY)?,
                        },
                        registers,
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
    files: Shared<OpenFile>,
    views: Views,
    credentials: Shared<Cred>,
    domains: Domains,
    handlers: Shared<SignalHandlers>,
    places: Shared<FsContext>,
    tables: Shared<FdTable>,
    terminals: Shared<Terminal>,
    io_rings: Shared<uring::Ring>,
    /// Those of the I/O of threads.
    priorities: Shared<AtomicU16>,
    undos: Shared<Undo>,
    limits: seccomp::record::Leaving,
    /// Those of `shmget`.
    segments: Segments,
    /// The signals of timers.
    sent: Sent,
}

impl Numbers {
    /// Adds the files of `all` to `record`, with their terminals and locks, and
    /// the timers, as those are read before any signal. The numbers are on the
    /// heap, and this is never inlined, as recording the threads goes deep.
    #[inline(never)]
    fn of(
        all: &Everybody,
        places: &mut Places<'_>,
        users: &mut UserNamespaces,
        record: &mut Record,
    ) -> Result<Box<Self>, Errno> {
        let reached = Reached::of(all, places, record)?;
        let numbers = files::Numbers {
            files: &reached.files,
            tables: &reached.tables,
            behind: &reached.behind,
            credentials: &reached.credentials,
            domains: &reached.domains,
            processes: &all.processes,
            views: &reached.views,
            named: &reached.named,
            queues: &reached.queues,
        };
        numbers.add(places, users, record)?;
        Self::after_files(reached, all, places, record)
    }

    /// Those of `all`, whose files are in `record` and have `reached` the rest.
    #[inline(never)]
    fn after_files(
        reached: Box<Reached>,
        all: &Everybody,
        places: &mut Places<'_>,
        record: &mut Record,
    ) -> Result<Box<Self>, Errno> {
        let Reached {
            spaces,
            files,
            views,
            credentials,
            domains,
            tables,
            behind,
            named: _,
            undos,
            segments,
            queues: _,
        } = *reached;
        let files::Behind {
            terminals,
            io_rings,
            ..
        } = *behind;
        let threads = || all.threads.iter().filter_map(|leaving| leaving.task.user());
        let processes = || all.processes.iter();
        consoles::leave_control(files.all(), record)?;
        loop_device::record::leave(record, places, |file| files.number_of(file))?;
        let (sent, timers) = Sent::with_timers(&all.processes)?;
        record.timers = timers;
        boxed(Self {
            spaces,
            files,
            views,
            credentials,
            domains,
            handlers: Shared::of(processes().map(|process| process.signal_handlers()))?,
            places: Shared::of(threads().filter_map(Thread::live_fs))?,
            tables,
            terminals,
            io_rings,
            priorities: Shared::of(
                threads().filter_map(|thread| thread.io_context.get().cloned()),
            )?,
            undos,
            segments,
            limits: seccomp::record::Leaving::of(threads())?,
            sent,
        })
    }
}

/// The files of threads and processes, and what has a number before those are
/// recorded.
struct Reached {
    spaces: Shared<Mm>,
    files: Shared<OpenFile>,
    views: Views,
    credentials: Shared<Cred>,
    domains: Domains,
    tables: Shared<FdTable>,
    behind: Box<files::Behind>,
    /// Whom files name by a serial number.
    named: Vec<Target>,
    undos: Shared<Undo>,
    segments: Segments,
    /// Those of `mq_open`.
    queues: mqueue::record::Numbers,
}

impl Reached {
    /// Those of `all`, on the heap. Never inlined, as recording the files goes
    /// deep.
    #[inline(never)]
    fn of(
        all: &Everybody,
        places: &mut Places<'_>,
        record: &mut Record,
    ) -> Result<Box<Self>, Errno> {
        let threads = || all.threads.iter().filter_map(|leaving| leaving.task.user());
        let processes = || all.processes.iter();
        let tables = Shared::of(threads().filter_map(Thread::live_files))?;
        let spaces = Shared::of(threads().filter_map(Thread::live_mm))?;
        let (files, sockets) = files::of(&tables, spaces.list())?;
        let credentials = {
            let of_threads = threads().map(Thread::own_cred);
            let of_processes = processes().map(|process| process.cred());
            let of_files = files.all().flat_map(|(_, file)| files::credentials(file));
            Shared::of(of_threads.chain(of_processes).chain(of_files))?
        };
        let behind = files::Behind::of(&files, sockets, &all.processes)?;
        let named = behind.named(&files)?;
        let views = Views::of(all, &files, spaces.list(), &named, places.first())?;
        views.check_numbers(all)?;
        views.check_groups(&record.control_groups)?;
        if let Some(names) = &views.first_names {
            name(&mut record.machine, names);
        }
        views.add_trees(places)?;
        let domains = {
            let of_credentials = credentials.list().iter();
            let of_credentials = of_credentials.filter_map(|cred| cred.domain.clone());
            let of_sockets = behind.unix_sockets().iter();
            let of_sockets = of_sockets.filter_map(|socket| socket.domain().cloned());
            let mut all = Vec::new();
            for domain in of_credentials.chain(of_sockets) {
                push(&mut all, domain)?;
            }
            Domains::add(&all, places, record)?
        };
        let undos = Shared::of(threads().filter_map(Thread::live_undo))?;
        let segments = ipc_record::add(views.ipcs(), &undos, threads(), places, record)?;
        let queues = mqueue::record::add(views.ipcs(), &files, places, record)?;
        if let Some(file) = translator() {
            record.machine.translator = files.number_of(&file)?;
        }
        boxed(Self {
            spaces,
            files,
            views,
            credentials,
            domains,
            tables,
            behind,
            named,
            undos,
            segments,
            queues,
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
        let mut own = Vec::new();
        for process in processes {
            gather(&mut own, |take| {
                let family = process.family.lock();
                let children = family.children.iter().enumerate();
                children.for_each(|(place, child)| take(&(child.pid(), place as u32)));
            })?;
            make_room(&mut places, own.len())?;
            places.append(&mut own);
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

/// The record of `all`, on a machine whose changed settings are these and whose
/// filesystems have these `mounts`, in which [`super::survey`] found nothing in
/// the way. Those on disks are at rest, as `on_disks` says, and others are made
/// of the disks in `lowers`.
pub fn programs(
    all: Everybody,
    settings: Vec<Setting>,
    mounts: &MountNs,
    on_disks: Parts,
    lowers: Vec<LowerDisk>,
) -> Result<Holding, Errno> {
    let record = without_programs(settings, on_disks, lowers)?;
    let left = with_files(record, mounts, |places, namespaces, record| {
        add(all, places, namespaces, record)
    })?;
    stack::has_order(left.record())?;
    Ok(left)
}

/// What the record has before anything of a program: the machine, its disks, the
/// control groups and the programs of `bpf`. Never inlined, as recording the
/// programs goes deep.
#[inline(never)]
fn without_programs(
    settings: Vec<Setting>,
    on_disks: Parts,
    lowers: Vec<LowerDisk>,
) -> Result<Box<Record>, Errno> {
    let mut record = machine_only(&UtsNs::initial());
    record.settings = settings;
    record.pci_functions = pci_functions()?;
    record.disk_settings = disk_settings()?;
    consoles::leave(&mut record)?;
    on_disks.leave(&mut record);
    record.lower_disks = lowers;
    mapper::record::leave(&mut record)?;
    zram::record::leave(&mut record)?;
    cgroup::record::leave(&mut record)?;
    bpf::record::leave(&mut record)?;
    Ok(record)
}

/// The memory of programs, their open files and the segments of `shmget`, which
/// a record has.
pub type Added = (Vec<Arc<Mm>>, Shared<OpenFile>, Segments);

/// Adds `mounts` to `record`, which has the filesystems on disks, then what
/// `add` finds, then the memory that it returns, and the files of all that.
pub fn with_files(
    mut record: Box<Record>,
    mounts: &MountNs,
    add: impl FnOnce(&mut Places<'_>, &mut UserNamespaces, &mut Record) -> Result<Added, Errno>,
) -> Result<Holding, Errno> {
    let mut filesystems = Filesystems::of(&record)?;
    let mut know = |filesystem: &_, is_internal| filesystems.know(filesystem, is_internal);
    let mut places = Places::of(mounts, &mut know)?;
    let mut namespaces = UserNamespaces::default();
    let (spaces, files, segments) = add(&mut places, &mut namespaces, &mut record)?;
    let known = (&files, segments);
    let around = show(&spaces, known, places, mounts, &mut namespaces, &mut record)?;
    with_memory(record, spaces, &files, around, filesystems, namespaces)
}

/// Adds the memory of `spaces`, and what they and `files` have `around` them.
/// Never inlined, so that nothing of it lies on the stack while the programs
/// are recorded, which goes deep.
#[inline(never)]
fn with_memory(
    mut record: Box<Record>,
    spaces: Vec<Arc<Mm>>,
    files: &Shared<OpenFile>,
    around: Box<Around<'_>>,
    filesystems: Filesystems,
    mut namespaces: UserNamespaces,
) -> Result<Holding, Errno> {
    let Around {
        shown,
        mut kept,
        mut in_swap,
        held,
    } = *around;
    let mut mounters = Vec::new();
    filesystems.leave(held, &mut record, &mut kept, &mut |cred, record| {
        with_credentials(cred, &mut mounters, &mut namespaces, record)
    })?;
    autofs::record::leave(&mut record, |pipe| files.number_of(pipe))?;
    // The sockets were not recorded in the order of these.
    let key = |socket: &parts::Holder| (socket.kind, socket.number);
    sort_by_key(&mut record.socket_filters, |own| key(&own.socket));
    sort_by_key(&mut record.socket_programs, |own| key(&own.socket));
    tcp::record::check(&record)?;
    let pages = (&mut kept, &mut in_swap);
    memory(&spaces, shown, &mut namespaces, &mut record, pages)?;
    in_swap.finish(&mut record)?;
    record.user_namespaces = namespaces.record()?;
    Holding::new(record, kept, spaces)
}

/// The number of `cred` in `record`, which has it from here on. `known` are those
/// that came in this way, with their numbers.
fn with_credentials(
    cred: &Arc<Cred>,
    known: &mut Vec<(Arc<Cred>, u32)>,
    namespaces: &mut UserNamespaces,
    record: &mut Record,
) -> Result<u32, Errno> {
    if let Some((_, number)) = known.iter().find(|(own, _)| Arc::ptr_eq(own, cred)) {
        return Ok(*number);
    }
    let number = record.credentials.last().map_or(0, |last| last.number) + 1;
    // No overlay that somebody within a domain mounted gets here.
    let own = thread::credentials(number, cred, &Domains::default(), namespaces)?;
    push(&mut record.credentials, own)?;
    push(known, (cred.clone(), number))?;
    Ok(number)
}

/// What the memory of programs has to do with besides them.
struct Around<'a> {
    shown: Shown<'a>,
    kept: Kept,
    in_swap: InSwap,
    held: Held,
}

/// Adds what the memory of `spaces` shows, with the requests of `io_submit` in
/// it and the rings of `io_uring` and of packet sockets, and after that no other
/// `places`. What it finds is on the heap, and this is never inlined, as the
/// files of `add` need the stack.
#[inline(never)]
fn show<'a>(
    spaces: &[Arc<Mm>],
    known: (&'a Shared<OpenFile>, Segments),
    mut places: Places<'_>,
    mounts: &MountNs,
    namespaces: &mut UserNamespaces,
    record: &mut Record,
) -> Result<Box<Around<'a>>, Errno> {
    let files = known.0;
    let mut kept = Kept::default();
    let shown = Shown::by(spaces, known, &mut places, record, &mut kept)?;
    aio::record::leave(spaces, files, |ring| shown.objects.ring(ring), record)?;
    uring::record::leave(files, |memory| shown.objects.ring(memory), record)?;
    packet::record::leave_rings(files, |memory| shown.objects.ring(memory), record)?;
    let in_swap = InSwap::of(&mut places, record)?;
    let held = places.finish(mounts, record, namespaces)?;
    boxed(Around {
        shown,
        kept,
        in_swap,
        held,
    })
}

/// Adds `all` to `record`, but for the memory that they have.
///
/// The open files take the most room on the stack, and nothing of what the
/// others need lies there meanwhile.
#[inline(never)]
fn add(
    mut all: Everybody,
    places: &mut Places<'_>,
    namespaces: &mut UserNamespaces,
    record: &mut Record,
) -> Result<Added, Errno> {
    sort_by_key(&mut all.threads, Leaving::tid);
    let numbers = Numbers::of(&all, places, namespaces, record)?;
    add_shared(&all, &numbers, places, namespaces, record)?;
    add_processes(&all, &numbers, namespaces, record)?;
    let Everybody { processes, threads } = all;
    add_registers(threads, record)?;
    drop(processes);
    // What names a process may have given it its serial number just before.
    record.machine.next_serial = NEXT_SERIAL.load(Ordering::Relaxed);
    let Numbers {
        spaces,
        files,
        segments,
        ..
    } = *numbers;
    Ok((spaces.into_all(), files, segments))
}

/// Adds what the processes and threads of `all` share.
#[inline(never)]
fn add_shared(
    all: &Everybody,
    numbers: &Numbers,
    places: &mut Places<'_>,
    namespaces: &mut UserNamespaces,
    record: &mut Record,
) -> Result<(), Errno> {
    numbers.views.add_to(record, namespaces)?;
    for (number, cred) in numbers.credentials.all() {
        push(
            &mut record.credentials,
            thread::credentials(number, cred, &numbers.domains, namespaces)?,
        )?;
    }
    for (number, actions) in numbers.handlers.all() {
        let handlers = process::handlers(actions)?;
        push(&mut record.handlers, parts::Handlers { number, handlers })?;
    }
    for (number, own) in numbers.places.all() {
        let (root, working, umask) = own.all();
        let own = parts::Places {
            number,
            root: places.place(&root)?,
            working: places.place(&working)?,
            umask,
        };
        push(&mut record.places, own)?;
    }
    numbers.limits.record(record)?;
    let mut keyrings = keys::record::Leaving::of(all.threads.len())?;
    for thread in all.threads.iter().filter_map(|leaving| leaving.task.user()) {
        keyrings.add(thread.tid(), &thread.keyrings().lock());
    }
    let number_of = &mut |ns: &_| namespaces.number_of(ns);
    let (keys, keyrings) = syscall::keys::ALL.leave(keyrings, number_of)?;
    record.keyrings = keyrings;
    record.keys = list_of(keys.len())?;
    for key in keys {
        record.keys.push(key.recorded(number_of)?);
        sched::reschedule_if_needed();
    }
    Ok(())
}

/// Adds the processes and threads of `all`.
#[inline(never)]
fn add_processes(
    all: &Everybody,
    numbers: &Numbers,
    namespaces: &mut UserNamespaces,
    record: &mut Record,
) -> Result<(), Errno> {
    let families = Families::of(&all.processes, &all.threads)?;
    for process in &all.processes {
        // It reads the timers before it looks for signals. One that runs out
        // meanwhile sends its signal once more under the next kernel, and none
        // gets lost.
        let recorded = process::recorded(process, numbers, &families, namespaces)?;
        push(&mut record.processes, recorded)?;
        sched::reschedule_if_needed();
    }
    for leaving in &all.threads {
        add_thread(leaving, numbers, &families, record)?;
        sched::reschedule_if_needed();
    }
    numbers.sent.send_the_rest_again(&mut record.timers);
    Ok(())
}

/// Adds the thread that is `leaving`. Never inlined, so that nothing of it is on
/// the stack while a process is recorded.
#[inline(never)]
fn add_thread(
    leaving: &Leaving,
    numbers: &Numbers,
    families: &Families,
    record: &mut Record,
) -> Result<(), Errno> {
    let recorded = thread::recorded(leaving, numbers, |child| families.is_behind(child))?;
    push(&mut record.threads, recorded)
}

#[inline(never)]
fn add_registers(threads: Vec<Leaving>, record: &mut Record) -> Result<(), Errno> {
    // There may be thousands, which take turns in it.
    let mut room = list_of(1)?;
    for mut leaving in threads {
        let tid = leaving.tid();
        CurrentArch::record(leaving.registers(&mut room)?, tid, record)?;
        sched::reschedule_if_needed();
    }
    Ok(())
}

/// What the calling thread goes on with when its call returns 0.
fn own_registers(task: &Task) -> Registers {
    // SAFETY: the thread's own frame stays for as long as its call.
    let mut registers = trace::own_registers(unsafe { &*task.trap_frame() });
    registers.frame.set_return(0);
    registers
}

/// Adds what the thread of `task`, which rests, has in its registers to `all`.
/// Never inlined, as the stack has little room and they are large.
#[inline(never)]
fn read_registers(task: &Arc<Task>, all: &mut Vec<Registers>) -> Result<(), Errno> {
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
                    context: CurrentArch::copy_user_context(&*thread.context())?,
                }
            };
            if asleep() == Some(before) {
                return push(all, registers);
            }
        }
        sched::yield_now();
    }
    Err(refused(&"a thread that rests does not sleep"))
}

/// What address spaces show besides pages of their own.
struct Shown<'a> {
    objects: user::leave::Objects<'a>,
    /// Where the program of each is.
    programs: Vec<Option<Place>>,
}

impl<'a> Shown<'a> {
    /// Adds what `spaces` show to `record`, which has their open files and the
    /// segments that they are `known` by, and its pages to `kept`.
    fn by(
        spaces: &[Arc<Mm>],
        known: (&'a Shared<OpenFile>, Segments),
        places: &mut Places<'_>,
        record: &mut Record,
        kept: &mut Kept,
    ) -> Result<Self, Errno> {
        let mut programs = Vec::new();
        for mm in spaces {
            let file = mm.with(|space| space.image().exe.clone());
            push(
                &mut programs,
                file.map(|file| places.place(&file)).transpose()?,
            )?;
        }
        let objects = user::leave::objects(spaces, known, places, record, kept)?;
        Ok(Self { objects, programs })
    }
}

/// Adds the memory of `spaces`, which have `shown` the rest, to `record`, and
/// all pages to `kept` or to those `in_swap`. The number of each is its place,
/// counted from 1.
fn memory(
    spaces: &[Arc<Mm>],
    shown: Shown<'_>,
    namespaces: &mut UserNamespaces,
    record: &mut Record,
    (kept, in_swap): (&mut Kept, &mut InSwap),
) -> Result<(), Errno> {
    let Shown { objects, programs } = shown;
    for ((number, mm), program) in (1..).zip(spaces).zip(programs) {
        let space = space(mm, number, program, &objects, namespaces, (kept, in_swap))?;
        push(&mut record.spaces, space)?;
    }
    Ok(())
}

fn space(
    mm: &Mm,
    number: u32,
    program: Option<Place>,
    objects: &user::leave::Objects<'_>,
    namespaces: &mut UserNamespaces,
    (kept, in_swap): (&mut Kept, &mut InSwap),
) -> Result<Space, Errno> {
    // Without `..`, as whoever adds a field has to see to it here.
    let Mm {
        core,
        exec_gain,
        barriers,
        // The pages and what maps them.
        space: _,
        owner,
        // The record has the contexts apart.
        aio: _,
        // The survey found that it is the first one.
        // What follows from the above.
        root: _,
        serial: _,
        has_grown: _,
        threads: _,
    } = mm;
    Ok(Space {
        dumpable: core.dumpable() as u16,
        exec_gain: exec_gain.bits() as u16,
        dump_filter: core.filter().0,
        barriers: barriers.load(Ordering::Relaxed),
        user_namespace: namespaces.number_of(owner)?,
        ..user::leave::space(mm, number, program, objects, kept, in_swap)?
    })
}

/// What a machine without a program leaves, whose names are in `uts`: its
/// `filesystems` on disks and those in memory.
#[cfg(feature = "handover")]
pub fn nothing(uts: &UtsNs, filesystems: Parts) -> Result<Holding, Errno> {
    let mut record = machine_only(uts);
    record.pci_functions = pci_functions()?;
    record.disk_settings = disk_settings()?;
    consoles::leave(&mut record)?;
    filesystems.leave(&mut record);
    let mut kept = Kept::default();
    crate::fs::memory::leave(&mut record, &mut kept)?;
    Holding::new(record, kept, Default::default())
}

/// The record of a machine without a program, whose names are in `uts`.
///
/// Never inlined, as a record is large and lies on the stack until it is in its
/// box.
#[inline(never)]
pub fn machine_only(uts: &UtsNs) -> Box<Record> {
    Box::new(Record::of_machine(machine(uts), wall::recorded()))
}

fn name(machine: &mut Machine, uts: &UtsNs) {
    machine.host_name = Bytes(uts.host.get());
    machine.domain_name = Bytes(uts.domain.get());
}

fn machine(uts: &UtsNs) -> Machine {
    Machine {
        next_pid: pid::last() + 1,
        boot_id: random::boot_id(),
        host_name: Bytes(uts.host.get()),
        domain_name: Bytes(uts.domain.get()),
        random_generation: random::generation(),
        next_inode: nameless::next(),
        next_namespace: namespace::next(),
        next_eventfd: eventfd::next(),
        next_serial: NEXT_SERIAL.load(Ordering::Relaxed),
        last_session: LAST_SESSION.load(Ordering::Relaxed),
        translator: 0,
    }
}
