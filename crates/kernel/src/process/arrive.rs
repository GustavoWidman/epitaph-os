//! The first process as the last kernel left it, from the record that
//! [`super::leave`] writes. It goes on where its call to start this kernel
//! returns.
//!
//! The record has been [checked](Record::check), so what an object names is
//! there. The patterns here name every field and have no `..`: what the record
//! has does not compile until somebody goes on with it.

mod files;
mod process;
mod thread;

use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use abi::Errno;
use cred::UserNs;
use handover::{parts, Error, Record, Why};
use vfs::{FsContext, Vfs};

use super::{
    clone::enter_user, coredump, limits, pid, rseq::Registration, table, Mm, Process, Resources,
    Thread,
};
use crate::{
    arch::{CurrentArch, Debug, Registers},
    mm::user::arrive::{self, Own},
    namespace::Namespaces,
    percpu::{self, CpuSet},
    sched::{self, Task},
    terminal::job,
    vdso,
};

type Made<T> = Result<T, Why>;

/// A process that is made and that nothing finds yet.
pub struct Arrived {
    pub process: Arc<Process>,
    pub task: Arc<Task>,
    pub(crate) number: pid::NewPid,
    /// What it maps besides its own pages.
    pub objects: arrive::Objects,
    timers: [parts::Timer; 3],
}

impl Arrived {
    /// Enters the process where everybody finds it and has its timers go on.
    /// Its thread, which it returns, runs once it is woken.
    pub fn enter(self) -> Arc<Task> {
        let Self {
            process,
            task,
            timers: [alarm, cpu @ ..],
            number,
            // Its memory has them.
            objects: _,
        } = self;
        process.publish();
        // The table of processes has it from here on.
        drop(number);
        process.begin_with(&task);
        process.go_on_with_recorded_alarm(&alarm);
        process.go_on_with_recorded_cpu_timers(&cpu);
        task
    }
}

/// The only process in `record`, which is the first one and has one thread,
/// in the tree of files `vfs`.
pub fn first(record: &Record, vfs: &Vfs, own: Own<'_>) -> Result<Arrived, Error> {
    let ([left], [thread], [credentials], [space]) = (
        &record.processes[..],
        &record.threads[..],
        &record.credentials[..],
        &record.spaces[..],
    ) else {
        return Err(part("record", wrong("not one process with one thread")));
    };
    let of = |name| move |why| part(name, why);
    let cred = Arc::new(thread::credentials(credentials).map_err(of("credentials"))?);
    let number = pid::claim(left.pid).map_err(|_| part("process", wrong("its number is taken")))?;
    let fs = Arc::new(FsContext::new(vfs.root()));
    fs.set_umask(thread.umask);

    let (mm, objects) = memory(record, space, own).map_err(of("address space"))?;
    let terminals = files::Terminals::of(record).map_err(of("terminal"))?;
    let files = files::table(record, left, &terminals, vfs, &fs).map_err(of("file"))?;
    terminals.go_on(record).map_err(of("terminal"))?;

    let process = process::made(left, thread, &cred).map_err(of("process"))?;
    if let Some(terminal) = terminals.get(left.terminal) {
        job::go_on(terminal, &process);
    }
    let Registers { frame, context } =
        CurrentArch::recorded(record, thread.tid).map_err(|why| part("registers", wrong(why)))?;
    limits::count_most_threads();
    table::init();
    let namespaces = Namespaces::initial(vfs.mounts().clone());
    let named = namespaces.uts.go_on_as(&record.machine);
    named.map_err(|_| part("machine", wrong("a name that is too long")))?;
    let resources = Resources::new(Some(mm), Arc::new(files), fs, namespaces);
    let made = thread::made(thread, &process, cred, resources, context);
    let task = task(made.map_err(of("thread"))?, thread).map_err(of("thread"))?;
    // SAFETY: the place at the top of the stack of a task that has not run is
    // for this, and nobody else writes it.
    unsafe { task.trap_frame().write(frame) };
    Ok(Arrived {
        process,
        task,
        number,
        objects,
        timers: left.timers,
    })
}

fn part(part: &'static str, why: Why) -> Error {
    Error { part, why }
}

/// Something that no kernel writes, or that this one has no place for.
fn wrong(what: &'static str) -> Why {
    Why::Value(what)
}

fn memory(record: &Record, space: &parts::Space, own: Own<'_>) -> Made<(Arc<Mm>, arrive::Objects)> {
    let why = |errno| match errno {
        Errno::ENOMEM => Why::NoMemory,
        _ => wrong("memory that does not fit together"),
    };
    let objects = arrive::objects(record, own).map_err(why)?;
    if !objects.all().all(|pages| vdso::knows(pages)) {
        return Err(wrong("a vDSO that this kernel does not know"));
    }
    let made = arrive::space(record, space, &objects, own).map_err(why)?;
    let mm = Mm::new(made, UserNs::INITIAL);
    let core = coredump::Choice::arrived(space.dumpable, space.dump_filter);
    let core = core.ok_or(wrong("no such choice of who may see it"))?;
    mm.core.inherit(&core);
    mm.barriers().store(space.barriers, Ordering::Relaxed);
    Ok((mm, objects))
}

/// The task of `thread`, which goes on in user mode with the registers that
/// its frame has by then.
fn task(thread: Thread, left: &parts::Thread) -> Made<Arc<Task>> {
    let cpus = CpuSet(left.affinity);
    let is_there = percpu::all().any(|cpu| cpus.contains(cpu.id));
    // As on Linux, where a CPU goes away that was the last one of a thread.
    let cpus = if is_there { cpus } else { CpuSet::ALL };
    let scheduling = thread::scheduling(left)?;
    let used = thread::usage(&left.used);
    let stack = sched::user_stack().map_err(|_| Why::NoMemory)?;
    let body = || enter_user as sched::Next;
    let task = sched::new_user_task("init", stack, thread, cpus, body);
    sched::set_scheduling(&task, |_| Ok(scheduling)).map_err(|_| wrong("another policy"))?;
    task.count_on_from(used.time.sample(), used.events.switches);
    Ok(task)
}
