//! The processes as the last kernel left them, from the record that
//! [`super::leave`] writes. Each thread goes on where it came to rest, and the
//! one that asked for this kernel where its call returns.
//!
//! The record has been [checked](Record::check), so what an object names is
//! there. The patterns here name every field and have no `..`: what the record
//! has does not compile until somebody goes on with it.

mod call;
mod check;
mod confine;
mod files;
mod process;
mod thread;
mod views;

use alloc::{
    boxed::Box,
    collections::BTreeMap,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    iter,
    ops::Range,
    sync::atomic::{AtomicU16, Ordering},
};

use abi::Errno;
use cred::{record::Arrived as UserNamespaces, Cred};
use handover::{
    parts::{
        self, of_net, CallFilter, GoesOn, Life, Place, ProcessTimer, TimerClock, TimerTells,
        INITIAL,
    },
    section::Section,
    sort_by_key, Error, Record, Why,
};
use vfs::{FdTable, FsContext, Vfs};

pub use self::check::check;
use self::{confine::Domains, views::Views};
use super::{
    clone::{self, Behind},
    coredump,
    cputime::CpuClock,
    cred::LAST_SESSION,
    limits, rest,
    rseq::Registration,
    seccomp, signal, table, timers,
    usage::Usage,
    Completion, Group, Mm, Pid, Process, Resources, SignalHandlers, Thread, NEXT_SERIAL,
};
use crate::{
    aio,
    arch::{CurrentArch, Debug, Registers},
    cgroup::record::Making,
    eventfd,
    fs::{nameless, nfsd, places},
    inet::{icmp, multicast, netfilter, tcp, udp},
    ipc::{self, sem::Undo},
    kexec::{memory::list_of, steps},
    mm::{
        swap,
        user::arrive::{self, Copied, Own, Shows},
        VirtAddr, PAGE_SIZE,
    },
    namespace,
    netdev::{config::record::routes, netlink, packet},
    percpu::{self, CpuSet},
    pidfd::record::Targets,
    sched::{self, Task},
    syscall,
    syscall::aio::Poll,
    terminal::{job, vt::record as consoles},
    vdso,
};

type Made<T> = Result<T, Why>;

/// Processes that are made and that nothing finds yet.
pub struct Arrived {
    /// In the order of the record.
    processes: Vec<Arc<Process>>,
    /// The first one of each process before its others, and those in the order
    /// in which they started.
    pub threads: Vec<Arc<Task>>,
    places: Numbered<Arc<FsContext>>,
    credentials: Numbered<Arc<Cred>>,
    /// Without a file yet.
    tables: Numbered<Arc<FdTable>>,
    terminals: files::Terminals,
    behind: files::Behind,
    targets: Targets,
    views: Views,
    /// Those that they have mapped.
    mapped: files::Mapped,
    /// What they map besides their own pages.
    pub objects: arrive::Objects,
    /// Their contexts of `io_setup`, still without a request.
    contexts: aio::record::Arrived,
}

/// Processes that everybody finds and whose threads do not run yet.
pub struct Entered {
    /// Both in the order of [`Arrived`].
    processes: Vec<Arc<Process>>,
    /// They run once they are woken.
    pub threads: Vec<Arc<Task>>,
    waiting: files::Waiting,
    /// Requests of `io_submit`.
    polls: Vec<Arc<Poll>>,
}

impl Arrived {
    /// Enters the processes of `record` where everybody finds them, with what
    /// they had among the `files`.
    pub fn enter(self, record: &Record, files: &mut places::Arrived) -> Result<Entered, Error> {
        self.publish(record, files)?;
        steps::end("processes in their places");
        let polls = self.open(record, files)?;
        steps::end("open files");
        // Once the files on them are open, as one may keep others from that.
        self.terminals.go_on(record).map_err(|why| Error {
            part: "terminal",
            why,
        })?;
        self.bring_in_locked();
        steps::end("terminals and locked pages");
        Ok(Entered {
            processes: self.processes,
            threads: self.threads,
            waiting: self.behind.into_waiting(),
            polls,
        })
    }

    /// Has everybody find the processes, and those be where they were.
    pub fn publish(&self, record: &Record, files: &mut places::Arrived) -> Result<(), Error> {
        rest::arrive();
        self.processes.iter().for_each(Process::publish);
        for task in &self.threads {
            let process = task.user().map(Thread::process);
            process.expect("a user task").go_on_with(task);
        }
        // Some may be in the directory of a process in `/proc`.
        for left in &record.places {
            let own = self.places.get(left.number);
            own.and_then(|own| go_to(&own, left, files))
                .map_err(|why| Error {
                    part: "places",
                    why,
                })?;
        }
        Ok(())
    }

    /// Opens the files that they had open, and returns the requests that are to
    /// wait for some of them.
    pub fn open(
        &self,
        record: &Record,
        files: &mut places::Arrived,
    ) -> Result<Vec<Arc<Poll>>, Error> {
        let needs = files::Needs {
            record,
            terminals: &self.terminals,
            behind: &self.behind,
            targets: &self.targets,
            processes: &self.processes,
            credentials: &self.credentials,
            tables: &self.tables,
            views: &self.views,
            mapped: &self.mapped,
            threads: &self.threads,
            contexts: &self.contexts,
        };
        let _opening = rest::Opening::begin();
        needs.open(files)
    }

    /// Brings in the pages of files that programs have locked, as far as that
    /// works, as those do not wait for a disk later.
    fn bring_in_locked(&self) {
        const STEP: u64 = 16 * PAGE_SIZE as u64;
        let threads = self.threads.iter().filter_map(|task| task.user());
        let mut last: Option<Arc<Mm>> = None;
        for mm in threads.filter_map(Thread::live_mm) {
            if last.as_ref().is_some_and(|last| Arc::ptr_eq(last, &mm)) {
                continue;
            }
            for Range { mut start, end } in mm.with(|space| space.locked_files()) {
                while start < end {
                    let step = start..end.min(start + STEP);
                    start = step.end;
                    mm.with_faults(|space| {
                        let mut pages = step.clone().step_by(PAGE_SIZE);
                        pages.try_for_each(|at| space.bring_in(VirtAddr::new(at)))
                    })
                    .unwrap_or_else(|_| start = end);
                    sched::reschedule_if_needed();
                }
            }
            last = Some(mm);
        }
    }
}

impl Entered {
    /// Has the requests that wait for files go on, then the timers of the
    /// processes and those behind their files as `record` has them, and then the
    /// connections. An alarm that runs out wakes a thread for its signal, so
    /// nothing that has to come before the programs may be left to do.
    /// The network namespaces are among `files`.
    pub fn set_timers(&self, record: &Record, files: &places::Arrived) {
        // The timers may be what they wait for.
        self.polls.iter().for_each(Poll::go_on);
        let all = || self.processes.iter().zip(&record.processes);
        // Those do not run out before a thread runs, which may set them anew.
        for (process, left) in all() {
            let [_, cpu @ ..] = &left.timers;
            process.go_on_with_recorded_cpu_timers(cpu);
        }
        for (process, left) in all() {
            let [alarm, ..] = &left.timers;
            process.go_on_with_recorded_alarm(alarm);
        }
        for (process, _) in all() {
            process.go_on_with_timers();
        }
        let timers = self.waiting.timers.0.iter();
        timers.for_each(|(_, timer)| timer.go_on());
        if let Err(why) = packet::record::go_on(record, &self.waiting.packet_sockets.0) {
            crate::fail(format_args!("cannot go on with packet sockets: {why}"));
        }
        // The sockets have to be there, as whoever sends to one that is not
        // gets told that there is none.
        let nets = || {
            let all = record.routing.iter().map(|left| left.net);
            let all = iter::once(INITIAL).chain(all.filter(|&number| number != INITIAL));
            all.map(|number| match files.net(number) {
                Ok(net) => (number, net),
                Err(why) => crate::fail(format_args!("cannot go on with the network: {why}")),
            })
        };
        for (number, net) in nets() {
            if of_net(&record.routing, number).is_empty() {
                continue;
            }
            net.hold_expiry();
            if let Err(why) = routes::go_on(record, &net, number) {
                crate::fail(format_args!("cannot go on with the network: {why:?}"));
            }
        }
        if let Some(network) = &record.network {
            let quiet = net::Instant(network.quiet_since);
            tcp::record::go_on(&self.waiting.tcp_sockets.0, quiet);
            for (_, net) in nets() {
                net.inet.connections.go_on(&net);
            }
        }
        for (number, net) in nets() {
            multicast::record::hear_again(record, &net, number);
        }
        udp::record::go_on(record, &self.waiting.udp_sockets.0);
        icmp::record::go_on(record, &self.waiting.raw_sockets.0);
        for (number, net) in nets() {
            multicast::record::tell_again(record, &net, number);
        }
        // The last, as those who listen need not hear of all this.
        let of_netlink = &self.waiting.netlink_sockets.0;
        if let Err(why) = netlink::record::go_on(record, of_netlink) {
            crate::fail(format_args!("cannot go on with netlink: {why:?}"));
        }
        for (_, net) in nets() {
            net.release_expiry();
            netfilter::go_on(&net);
        }
        consoles::go_on(record);
        if let Err(why) = nfsd::record::go_on(record, |number| files.net(number)) {
            crate::fail(format_args!("cannot go on with servers of NFS: {why}"));
        }
        // The first thing that they do is to connect.
        if let Err(why) = files.begin_served() {
            crate::fail(format_args!("cannot go on with servers of files: {why:?}"));
        }
    }
}

fn go_to(own: &FsContext, left: &parts::Places, files: &mut places::Arrived) -> Made<()> {
    // Without `..`, as whoever adds a field has to see to it here.
    let parts::Places {
        number: _,
        root,
        working,
        umask,
    } = left;
    own.go_on_at(files.path(root)?, files.path(working)?);
    own.set_umask(*umask);
    Ok(())
}

/// Things of a record by their numbers, in the order of those.
struct Numbered<T>(Vec<(u32, T)>);

impl<T: Clone> Numbered<T> {
    /// Makes one of each of `left`.
    fn of<L>(
        left: &[L],
        number: impl Fn(&L) -> u32,
        mut make: impl FnMut(&L) -> Made<T>,
    ) -> Made<Self> {
        let mut made = list_of(left.len()).map_err(|_| Why::NoMemory)?;
        for left in left {
            made.push((number(left), make(left)?));
        }
        Ok(Self(made))
    }

    fn get(&self, number: u32) -> Made<T> {
        let at = self.0.binary_search_by_key(&number, |(number, _)| *number);
        let at = at.map_err(|_| wrong("something that is not there"))?;
        Ok(self.0[at].1.clone())
    }
}

/// What the threads of a record name, some of it together.
struct Parts {
    spaces: Numbered<Arc<Mm>>,
    credentials: Numbered<Arc<Cred>>,
    places: Numbered<Arc<FsContext>>,
    tables: Numbered<Arc<FdTable>>,
    targets: Targets,
    /// Those of the I/O of threads.
    priorities: BTreeMap<u32, Arc<AtomicU16>>,
    undos: BTreeMap<u32, Arc<Undo>>,
    /// What parents wait for, by the thread that they made.
    behind: BTreeMap<Pid, Arc<Completion>>,
    views: Views,
    keyrings: keys::record::Arrived,
    limits: seccomp::record::Arrived,
}

/// All processes in `record`, whose files are among those that have come
/// along, in the tree `vfs`.
pub fn all(
    record: &Record,
    among: &mut places::Arrived,
    vfs: &Vfs,
    own: Own<'_>,
) -> Result<Arrived, Error> {
    nameless::go_on_from(record.machine.next_inode);
    namespace::go_on_from(record.machine.next_namespace);
    eventfd::go_on_from(record.machine.next_eventfd);
    NEXT_SERIAL.store(record.machine.next_serial, Ordering::Relaxed);
    LAST_SESSION.store(record.machine.last_session, Ordering::Relaxed);
    let users = among.users();
    let views = Views::of(record, users.clone(), among, vfs.mounts().clone())?;
    let domains = Domains::of(record, among)?;
    let credentials = Numbered::of(
        &record.credentials,
        |left| left.number,
        |left| thread::credentials(left, &users, &domains).map(Arc::new),
    )
    .map_err(of("credentials"))?;
    steps::end("views and credentials");
    let ipc = ipc::record::Arrived::of(record, |number| views.ipc(number), |at| among.path(at));
    let ipc = ipc.map_err(of("objects of System V"))?;
    let mapped = files::Mapped::of(record, &credentials, among).map_err(of("mapped file"))?;
    steps::end("mapped files");
    swap::record::arrive(record, |place| among.path(place)).map_err(of("swap area"))?;
    let mut making = Making::default();
    let memory = memory(record, &mapped, &ipc, &users, among, own, &mut making);
    let (spaces, objects, contexts) = memory.map_err(of("address space"))?;
    steps::end("address spaces");
    let handlers = Numbered::of(
        &record.handlers,
        |left| left.number,
        |left| Ok(process::actions(&left.handlers)),
    )
    .map_err(of("signal handlers"))?;
    let places = Numbered::of(
        &record.places,
        |left| left.number,
        // It gets there once it can be found itself.
        |_| Ok(Arc::new(FsContext::new(vfs.root()))),
    )
    .map_err(of("places"))?;
    let terminals = files::Terminals::of(record, among).map_err(of("terminal"))?;
    limits::count_most_threads();
    table::init();
    let processes = processes(
        record,
        &credentials,
        &handlers,
        &terminals,
        &mut making,
        &users,
        among,
    )
    .map_err(of("process"))?;
    let targets = Targets::of(record, &processes, |number| among.pids(number));
    let targets = targets.map_err(of("pidfd"))?;
    let behind = files::Behind::of(record, &targets, &credentials, &domains, &views, &objects)?;
    let tables = Numbered::of(
        &record.descriptors,
        |left| left.number,
        // The limit may be below a descriptor that was open before it.
        |_| Ok(Arc::new(FdTable::new(u32::MAX))),
    )
    .map_err(of("descriptors"))?;
    let mut parts = Parts {
        spaces,
        credentials,
        places,
        tables,
        targets,
        priorities: BTreeMap::new(),
        undos: BTreeMap::new(),
        behind: BTreeMap::new(),
        views,
        keyrings: syscall::keys::ALL
            .arrive(&record.keys, &record.keyrings, |number| users.get(number))
            .map_err(of("keyrings"))?,
        limits: seccomp::record::Arrived::of(record).map_err(of(CallFilter::NAME))?,
    };
    let threads = threads(record, &processes, &mut parts, &mut making).map_err(of("thread"))?;
    drop(making);
    for left in &record.semaphore_undos {
        let undo = parts.undos.get(&left.owner);
        let undo = undo.ok_or(wrong("what no thread takes back"));
        let done = undo.and_then(|undo| ipc.take_back(left, undo));
        done.map_err(of(parts::SemaphoreUndo::NAME))?;
        sched::reschedule_if_needed();
    }
    let waiting = wait_for_semaphores(&record.semaphore_waits, &ipc, &threads);
    waiting.map_err(of(parts::SemaphoreWait::NAME))?;
    let timed = timers(record, &processes, &threads);
    if timed.is_err() {
        // One on the CPU time of its own process would keep that.
        processes.iter().for_each(|process| process.delete_timers());
    }
    timed.map_err(of(ProcessTimer::NAME))?;
    steps::end("processes and threads");
    Ok(Arrived {
        processes,
        threads,
        behind,
        places: parts.places,
        credentials: parts.credentials,
        tables: parts.tables,
        terminals,
        targets: parts.targets,
        views: parts.views,
        mapped,
        objects,
        contexts,
    })
}

/// Those with this number in `record`, whose user namespaces are `users`, and
/// which are of no Landlock domain.
pub fn credentials(record: &Record, number: u32, users: &UserNamespaces) -> Made<Arc<Cred>> {
    let all = &record.credentials;
    let at = all.binary_search_by_key(&number, |own| own.number);
    let left = &all[at.map_err(|_| wrong("no such credentials"))?];
    thread::credentials(left, users, &Domains::default()).map(Arc::new)
}

/// The error that says why there is no section with this name.
fn of(part: &'static str) -> impl Fn(Why) -> Error {
    move |why| Error { part, why }
}

/// Something that no kernel writes, or that this one has no place for.
fn wrong(what: &'static str) -> Why {
    Why::Value(what)
}

fn memory(
    record: &Record,
    mapped: &files::Mapped,
    ipc: &ipc::record::Arrived,
    users: &UserNamespaces,
    among: &mut places::Arrived,
    own: Own<'_>,
    making: &mut Making,
) -> Made<(Numbered<Arc<Mm>>, arrive::Objects, aio::record::Arrived)> {
    let why = |errno| match errno {
        Errno::ENOMEM => Why::NoMemory,
        Errno::ENOENT => wrong("a file that is not there"),
        _ => wrong("memory that does not fit together"),
    };
    let _copied = Copied::of(record, own).map_err(why)?;
    let mut find = |place: &Place| {
        among.path(place).map_err(|why| match why {
            Why::NoMemory => Errno::ENOMEM,
            _ => Errno::ENOENT,
        })
    };
    let opened = |number| mapped.get(number).ok_or(Errno::ENOENT);
    let objects = arrive::objects(record, &opened, &mut find, own).map_err(why)?;
    if !objects.vdsos().all(|(pages, _)| vdso::knows(&pages)) {
        return Err(wrong("a vDSO that this kernel does not know"));
    }
    let mut groups = BTreeMap::new();
    for process in &record.processes {
        groups.entry(process.space).or_insert(process.control_group);
    }
    let requests = aio::record::of_spaces(record)?;
    let mut contexts = BTreeMap::new();
    let shown = Shows {
        objects: &objects,
        segments: &|number| ipc.attach(number),
    };
    let make = |space: &parts::Space| {
        making.is_for(groups.get(&space.number).copied().unwrap_or(0));
        let made = arrive::space(record, space, shown, &mut find, own).map_err(why)?;
        let mm = Mm::new(made, users.get(space.user_namespace)?);
        mm.core.inherit(&choice(space)?);
        let gain = mm.exec_gain.refuse(space.exec_gain.into());
        gain.map_err(|_| wrong("no such choice of what may run in it"))?;
        mm.barriers().store(space.barriers, Ordering::Relaxed);
        aio::record::arrive(&requests, space.number, &mm, &objects, &mut contexts)?;
        Ok(mm)
    };
    let spaces = Numbered::of(&record.spaces, |space| space.number, make)?;
    making.is_for(0);
    Ok((spaces, objects, contexts))
}

/// Who may see the memory of `space`, and what of it goes into a core dump.
fn choice(space: &parts::Space) -> Made<coredump::Choice> {
    let choice = coredump::Choice::arrived(space.dumpable.into(), space.dump_filter);
    choice.ok_or(wrong("no such choice of who may see it"))
}

/// All processes, without their threads.
fn processes(
    record: &Record,
    credentials: &Numbered<Arc<Cred>>,
    handlers: &Numbered<Arc<SignalHandlers>>,
    terminals: &files::Terminals,
    making: &mut Making,
    users: &UserNamespaces,
    among: &places::Arrived,
) -> Made<Vec<Arc<Process>>> {
    let left = &record.processes;
    let place_of = |pid: Pid| {
        let at = left.binary_search_by_key(&pid, |left| left.pid);
        at.map_err(|_| wrong("no such process"))
    };
    let mut used = list_of(left.len()).map_err(|_| Why::NoMemory)?;
    used.resize(left.len(), Usage::default());
    for thread in &record.threads {
        used[place_of(thread.process)?].add(thread::usage(&thread.used));
    }
    let mut made = list_of(left.len()).map_err(|_| Why::NoMemory)?;
    for (left, used) in left.iter().zip(&used) {
        making.is_for(left.control_group);
        let cred = credentials.get(left.credentials)?;
        let handlers = handlers.get(left.handlers)?;
        let pids = among.pids(left.namespace)?;
        let process = process::made(left, &pids, used, &cred, handlers, users)?;
        process.hold_numbers();
        if process.identity().is_reaper() {
            pids.set_reaper(&process);
        }
        let has_ended = matches!(left.life, Life::Ended(_));
        process.go_on_in(left.control_group, has_ended);
        let terminal = match left.terminal {
            0 => None,
            number => Some(terminals.get(number)?),
        };
        let hung_up = left.hung_up.map(|[pgid, sid]| Group { pgid, sid });
        job::go_on(&process, terminal, hung_up);
        made.push(process);
    }
    making.is_for(0);
    let mut children = list_of(left.len()).map_err(|_| Why::NoMemory)?;
    for (at, left) in left.iter().enumerate() {
        if left.parent != 0 {
            children.push((place_of(left.parent)?, left.place, at));
        }
        if left.tracer > 0 {
            process::trust(&made[at], &made[place_of(left.tracer)?]);
        }
    }
    sort_by_key(&mut children, |child| *child);
    for (parent, _, child) in children {
        process::join(&made[child], &made[parent]);
    }
    Ok(made)
}

/// The threads of the `processes`, in the order in which they come to those.
fn threads(
    record: &Record,
    processes: &[Arc<Process>],
    parts: &mut Parts,
    making: &mut Making,
) -> Made<Vec<Arc<Task>>> {
    for thread in &record.threads {
        if let GoesOn::BehindChild(child) = thread.goes_on {
            parts.behind.insert(child, Completion::new());
        }
    }
    // In the order of their ids, as those of the record are.
    let mut made = list_of(record.threads.len()).map_err(|_| Why::NoMemory)?;
    for left in &record.threads {
        let at = processes.binary_search_by_key(&left.process, |process| process.pid());
        let process = &processes[at.map_err(|_| wrong("no such process"))?];
        making.is_for(process.membership().group());
        made.push(one(record, left, process, parts)?);
        // The process holds that of its first one.
        if left.tid != left.process {
            process.pid_ns().hold(left.tid);
        }
        sched::reschedule_if_needed();
    }
    making.is_for(0);
    for (process, left) in processes.iter().zip(&record.processes) {
        if left.mother != 0 {
            let at = record
                .threads
                .binary_search_by_key(&left.mother, |thread| thread.tid);
            let at = at.map_err(|_| wrong("no such thread"))?;
            *process.mother.lock() = Arc::downgrade(&made[at]);
        }
    }
    sort_by_key(&mut made, |task| {
        let thread = task.user().expect("a user task");
        let process = thread.process().pid();
        (
            process,
            thread.tid() != process,
            thread.started,
            thread.tid(),
        )
    });
    Ok(made)
}

/// The `threads` by their ids.
fn by_tid(threads: &[Arc<Task>]) -> Made<Vec<(Pid, &Arc<Task>)>> {
    let mut all = list_of(threads.len()).map_err(|_| Why::NoMemory)?;
    let own = threads.iter();
    all.extend(own.filter_map(|task| Some((task.user()?.tid(), task))));
    sort_by_key(&mut all, |(tid, _)| *tid);
    Ok(all)
}

/// Has those of the `threads` that rested in `semop` wait there, in the order of
/// `all`.
fn wait_for_semaphores(
    all: &[parts::SemaphoreWait],
    ipc: &ipc::record::Arrived,
    threads: &[Arc<Task>],
) -> Made<()> {
    if all.is_empty() {
        return Ok(());
    }
    let by_tid = by_tid(threads)?;
    for left in all {
        let at = by_tid.binary_search_by_key(&left.thread, |(tid, _)| *tid);
        let at = at.map_err(|_| wrong("no such thread"))?;
        let thread = by_tid[at].1.user().ok_or(wrong("no such thread"))?;
        let undo = thread.live_undo();
        let wait = ipc.wait(left, thread.process().pid(), undo.as_deref())?;
        thread.keep_semaphore_wait(wait);
        sched::reschedule_if_needed();
    }
    Ok(())
}

/// Gives the `processes` the timers of `timer_create`, which do not run yet.
fn timers(record: &Record, processes: &[Arc<Process>], threads: &[Arc<Task>]) -> Made<()> {
    if record.timers.is_empty() {
        return Ok(());
    }
    let process = |pid: Pid| {
        let at = processes.binary_search_by_key(&pid, |process| process.pid());
        at.ok().map(|at| processes[at].clone())
    };
    let by_tid = by_tid(threads)?;
    let thread = |tid: Pid| {
        let at = by_tid.binary_search_by_key(&tid, |(tid, _)| *tid);
        at.ok().map(|at| by_tid[at].1.clone())
    };
    for left in &record.timers {
        let owner = process(left.process).ok_or(wrong("no such process"))?;
        let time = match &left.clock {
            TimerClock::Cpu(time) => CpuClock::arrived(time, process, thread),
            _ => None,
        };
        let told = match left.tells {
            TimerTells::Thread(tid) => thread(tid),
            _ => None,
        };
        let told = told.map_or_else(Weak::new, |task| Arc::downgrade(&task));
        timers::record::arrive(left, &owner, time, told).ok_or(wrong("no such clock"))?;
        sched::reschedule_if_needed();
    }
    for process in processes {
        signal::tell_timers(process, &process.pending.lock());
    }
    for thread in threads.iter().filter_map(|task| task.user()) {
        thread.with_signals(|signals| signal::tell_timers(thread.process(), &signals.pending));
    }
    Ok(())
}

/// The thread `left` of `process`, with its registers in its frame. Never
/// inlined, as those and the thread are large, and ordering all threads has
/// lists of its own on the stack.
#[inline(never)]
fn one(
    record: &Record,
    left: &parts::Thread,
    process: &Arc<Process>,
    parts: &mut Parts,
) -> Made<Arc<Task>> {
    let Registers { frame, context } = CurrentArch::recorded(record, left.tid).map_err(wrong)?;
    let leader = record
        .processes
        .binary_search_by_key(&left.process, |process| process.pid);
    let leader = &record.processes[leader.map_err(|_| wrong("no such process"))?];
    if matches!(leader.life, Life::Ended(_)) {
        return Err(wrong("one of a process that ended"));
    }
    let tables = parts.tables.get(left.descriptors)?;
    let places = parts.places.get(left.places)?;
    if Arc::strong_count(&places) > 2 {
        places.share();
    }
    let namespaces = parts.views.get(left.view)?;
    let ipc = namespaces.ipc.clone();
    let space = parts.spaces.get(leader.space)?;
    let mut resources = Resources::new(Some(space), tables, places, namespaces);
    if left.semaphores != 0 {
        let undo = parts.undos.entry(left.semaphores);
        resources.undo = Some(undo.or_insert_with(|| Undo::new(ipc)).clone());
    }
    let cred = parts.credentials.get(left.credentials)?;
    let thread = thread::made(left, process, cred, resources, context)?;
    let priority = thread::io_priority(left)?;
    if left.io_context != 0 {
        let shared = parts.priorities.entry(left.io_context);
        let shared = shared.or_insert_with(|| Arc::new(priority.into()));
        thread.io_context.call_once(|| shared.clone());
    }
    parts.limits.limit(&thread, left.limits)?;
    *thread.keyrings().lock() = parts.keyrings.take(left.tid);
    *thread.vfork.lock() = parts.behind.get(&left.tid).cloned();
    *thread.end.lock() = parts.targets.end_of(left.tid);
    let behind = match &left.goes_on {
        GoesOn::InUserMode => None,
        GoesOn::InCall(call) => {
            thread.set_restart(call::restart(call)?);
            None
        }
        GoesOn::BehindChild(child) => Some(Behind {
            child: *child,
            runs: parts.behind[child].clone(),
        }),
    };
    let task = task(thread, left, behind)?;
    // SAFETY: the place at the top of the stack of a task that has not run is
    // for this, and nobody else writes it.
    unsafe { task.trap_frame().write(frame) };
    Ok(task)
}

/// The task of `thread`, which goes on with the registers that its frame has
/// by then, once it is not `behind` its child any more.
fn task(thread: Box<Thread>, left: &parts::Thread, behind: Option<Behind>) -> Made<Arc<Task>> {
    let cpus = CpuSet(left.wish);
    let is_there = percpu::all().any(|cpu| cpus.contains(cpu.id));
    // As on Linux, where a CPU goes away that was the last one of a thread.
    let cpus = if is_there { cpus } else { CpuSet::ALL };
    let scheduling = thread::scheduling(left)?;
    let used = thread::usage(&left.used);
    let stack = sched::user_stack().map_err(|_| Why::NoMemory)?;
    let name = if left.tid == 1 { "init" } else { "user" };
    let body = || {
        behind.into_iter().for_each(Behind::wait);
        clone::go_on as sched::Next
    };
    let task = sched::new_user_task(name, stack, thread, cpus, body);
    sched::set_scheduling(&task, |_| Ok(scheduling)).map_err(|_| wrong("another policy"))?;
    task.count_on_from(used.time.sample(), used.events.switches);
    Ok(task)
}
