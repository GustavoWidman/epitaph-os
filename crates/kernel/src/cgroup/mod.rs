//! Control groups, cgroup v2: one hierarchy of groups of processes, which
//! programs shape through the files of [`files`].
//!
//! The `cgroup` crate keeps the hierarchy and its rules. Each process keeps
//! the number of its group ([`Membership`](crate::process::Membership)), and
//! what is done to a group finds its members among all processes. A process
//! that nobody put in a group is in the root, which counts nothing, so its
//! forks and exits never come here.
//!
//! The hierarchy's lock comes before that of the process table and those of
//! the threads of processes. No file is told of a change under it.

mod devices;
pub mod files;
pub mod io;
pub mod memory;
mod packets;
pub mod record;
mod sockets;

use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::fmt::Write;

use abi::{Errno, Signal};
use cgroup::{
    memory::{SwapEvent, Tally},
    Controllers, Effect, File, Start,
};
use cred::Cred;
use spin::Once;
use vfs::{Access, OpenFile};

use self::files::Dir;
use crate::{
    mm::PAGE_SIZE,
    namespace::CgroupNs,
    percpu::{self, CpuSet},
    process::{
        self,
        signal::{self, SI_KERNEL},
        Pid, Process,
    },
    procfs::Lines,
    sched::{self, Place, Sample, Split},
    sync::IrqSpinLock,
};

pub use self::devices::{change_filters, go_on_with_filters, permit_device};
pub use self::files::inode_number;
pub use self::packets::{refresh, DatagramCache, Direct, PacketFilters};
pub use self::sockets::{watches_sockets, Bound};
pub use cgroup::{devices::Filter, Id, Members, ROOT};

type Tree = cgroup::Tree<Arc<Dir>>;

static TREE: Once<IrqSpinLock<Tree>> = Once::new();

/// Runs `f` on the hierarchy, and then tells those who wait on the files
/// that `f` changed.
pub fn with_tree<R>(f: impl FnOnce(&mut Tree) -> R) -> R {
    let tree = TREE.call_once(|| {
        let root = Dir::new(ROOT, 0o555, 0, 0, None);
        let controllers = Controllers::CPU
            .with(Controllers::MEMORY)
            .with(Controllers::PIDS)
            .with(Controllers::CPUSET)
            .with(Controllers::IO);
        IrqSpinLock::new(Tree::new(root, controllers).with_cpus(percpu::online().0))
    });
    let (result, changed) = {
        let mut tree = tree.lock();
        let result = f(&mut tree);
        (result, tree.take_changed())
    };
    for (dir, file) in changed {
        dir.changed(file);
    }
    result
}

/// What `/proc/<pid>/cgroup` shows of `process` to the caller. `ESRCH` once
/// it is reaped and its group is gone.
pub fn path_of(process: &Process) -> Result<Vec<u8>, Errno> {
    let from = CgroupNs::current().root();
    match process.membership().group() {
        group if group == from => Ok(b"/".to_vec()),
        _ => with_tree(|tree| tree.path(process.membership().group(), from)).ok_or(Errno::ESRCH),
    }
}

/// What `/proc/cgroups` shows: each controller, the hierarchy it is in and
/// how many groups that has.
pub fn controllers() -> String {
    let (count, available) = with_tree(|tree| (tree.count(), tree.controllers(ROOT)));
    let mut text = String::from("#subsys_name\thierarchy\tnum_cgroups\tenabled\n");
    for name in available.names() {
        let _ = writeln!(text, "{name}\t0\t{count}\t1");
    }
    text
}

/// Every process in group `id` or below it. Call it with the hierarchy, so
/// that none moves meanwhile.
pub(crate) fn processes_within(tree: &Tree, id: Id) -> Vec<Arc<Process>> {
    let mut found = Vec::new();
    process::for_each(|process| {
        let group = process.membership().group();
        if group == id || group != ROOT && tree.is_within(group, id) {
            found.push(process.clone());
        }
    });
    found
}

/// Writes the ids in `cgroup.procs`, or in `cgroup.threads`, of group `id`.
fn members(id: Id, threads: bool, out: &mut Lines) {
    process::for_each(|process| {
        if process.membership().group() != id {
            return;
        }
        process.with_threads(|tasks| {
            if threads {
                for thread in tasks.iter().filter_map(|task| task.user()) {
                    let _ = writeln!(out, "{}", process::shown(thread.tid()));
                }
            } else if !tasks.is_empty() {
                let _ = writeln!(out, "{}", process::shown(process.pid()));
            }
        });
    });
}

fn pressure(id: Id) -> Result<Arc<crate::psi::Monitor>, Errno> {
    with_tree(|tree| tree.find(id))
        .and_then(|dir| dir.pressure.clone())
        .ok_or(Errno::ENODEV)
}

/// What `file` of group `id` says.
fn read(id: Id, file: File) -> Result<Vec<u8>, Errno> {
    if file == File::Pressure {
        return Ok(if pressure(id)?.enabled() {
            "1\n"
        } else {
            "0\n"
        }
        .into());
    }
    if let Some(text) = with_tree(|tree| tree.read(id, file))? {
        return Ok(text.into_bytes());
    }
    match file {
        File::CpuStat => cpu_stat(id).map(String::into_bytes),
        File::IoStat => io::stat(id).map(String::into_bytes),
        File::MemoryCurrent
        | File::MemoryPeak
        | File::MemoryStat
        | File::MemorySwapCurrent
        | File::MemorySwapEvents
        | File::MemorySwapPeak => memory_use(id, file).map(String::into_bytes),
        _ => {
            let mut out = Lines::default();
            members(id, file == File::Threads, &mut out);
            out.into_bytes()
        }
    }
}

/// `cpu.stat`: what the group and those below it used, or for the root
/// every task there is, and what its limit did.
fn cpu_stat(id: Id) -> Result<String, Errno> {
    let (used, throttling) = with_tree(|tree| {
        let group = tree.find(id).ok_or(Errno::ENODEV)?;
        let used = if id == ROOT {
            let mut sum = Split::default();
            for times in percpu::all().map(sched::cpu_times) {
                sum.add(times.busy());
            }
            sum
        } else {
            let mut sum = Sample::default();
            for below in tree.within(id) {
                sum.add(below.cpu().time());
            }
            group.cpu().show(sum)
        };
        let limits = tree.controllers(id).contains(Controllers::CPU);
        Ok((used, limits.then(|| group.cpu().throttling())))
    })?;
    let mut text = format!(
        "usage_usec {}\nuser_usec {}\nsystem_usec {}\nnice_usec 0\n",
        used.total() / 1000,
        used.user / 1000,
        used.system / 1000
    );
    if let Some(throttling) = throttling {
        let _ = writeln!(
            text,
            "nr_periods {}\nnr_throttled {}\nthrottled_usec {}\nnr_bursts 0\nburst_usec 0",
            throttling.periods,
            throttling.throttled_periods,
            throttling.throttled_time / 1000
        );
    }
    Ok(text)
}

/// What `file` says of the memory of group `id`.
fn memory_use(id: Id, file: File) -> Result<String, Errno> {
    let dir = with_tree(|tree| tree.find(id)).ok_or(Errno::ENODEV)?;
    Ok(match (dir.memory(), file) {
        (Some(account), File::MemoryCurrent) => bytes_line(memory::used(&account)),
        (Some(account), File::MemoryPeak) => bytes_line(account.peak()),
        (Some(account), File::MemorySwapCurrent) => bytes_line(account.swap()),
        (Some(account), File::MemorySwapPeak) => bytes_line(account.swap_peak()),
        (Some(account), File::MemorySwapEvents) => swap_events(&account),
        (Some(account), _) => account.tally().text(),
        (None, File::MemoryStat) => Tally::default().text(),
        (None, File::MemorySwapEvents) => "high 0\nmax 0\nfail 0\n".into(),
        (None, _) => bytes_line(0),
    })
}

/// `memory.swap.events`: how often a page of the group could not go to
/// swap for `memory.swap.max`, and at all. `memory.swap.high` is not kept.
fn swap_events(account: &memory::Account) -> String {
    let max = account.swap_events(SwapEvent::Max);
    let fail = account.swap_events(SwapEvent::Fail);
    format!("high 0\nmax {max}\nfail {fail}\n")
}

/// The line that gives `pages` in bytes.
fn bytes_line(pages: u64) -> String {
    format!("{}\n", pages * PAGE_SIZE as u64)
}

/// What the pages of processes in group `id` are charged to.
pub fn account(tree: &Tree, id: Id) -> Option<Arc<memory::Account>> {
    let counted = tree.nearest_with(id, Controllers::MEMORY)?;
    tree.handle(counted).memory()
}

/// Where the scheduler has the tasks of group `id`: nowhere special when it
/// is the root.
pub fn place(tree: &Tree, id: Id) -> Option<Place> {
    let weighed = tree.nearest_with(id, Controllers::CPU);
    (id != ROOT).then(|| Place {
        group: tree.handle(id).cpu().clone(),
        weighed: weighed.map(|id| tree.handle(id).cpu().clone()),
    })
}

/// The CPUs that the tasks of group `id` may run on.
pub fn cpus(tree: &Tree, id: Id) -> CpuSet {
    match id {
        ROOT => CpuSet::ALL,
        id => CpuSet(tree.cpus(id)),
    }
}

/// Has `processes`, those of a group whose CPUs changed, run on what their
/// groups have now. The hierarchy is free between any two of them, for there
/// may be many. Nobody is left with other CPUs than those of its group: a
/// grant reads them anew, so the last of several writers wins for every
/// process, and who forks or moves meanwhile takes them from the hierarchy.
pub(crate) fn grant_each(processes: Vec<Arc<Process>>) {
    for process in processes {
        with_tree(|tree| process.grant(tree));
    }
}

/// What `/proc/<pid>/cpuset` shows of `process` to the caller: the group that
/// its CPUs are those of. `ESRCH` once it is reaped and its group is gone.
pub fn cpuset_of(process: &Process) -> Result<Vec<u8>, Errno> {
    let from = CgroupNs::current().root();
    with_tree(|tree| {
        let group = process.membership().group();
        tree.path(group, from)?;
        let group = tree.nearest_with(group, Controllers::CPUSET);
        tree.path(group.unwrap_or(ROOT), from)
    })
    .ok_or(Errno::ESRCH)
}

/// Who does something to a group: for a file of it, whoever opened that.
pub struct Doer<'a> {
    pub cred: &'a Cred,
    /// The group its cgroup namespace starts at.
    pub from: Id,
}

/// Writes `data` to `file` of group `id`, which `doer` opened. `EPERM` for
/// what the group may do, from a namespace that starts at it, when
/// namespaces are handed groups.
fn write(id: Id, file: File, data: &[u8], doer: &Doer) -> Result<(), Errno> {
    if matches!(file, File::Procs | File::Threads) {
        return attach(id, data, doer, file == File::Threads);
    }
    if id == doer.from && id != ROOT && files::delegates() && !file.is_delegated() {
        return Err(Errno::EPERM);
    }
    if file == File::Pressure {
        let value = cgroup::number::int(cgroup::number::trimmed(data)?)?;
        if !(0..=1).contains(&value) {
            return Err(Errno::ERANGE);
        }
        return pressure(id)?.keep(value == 1);
    }
    let still = (file == File::SubtreeControl).then(io::hold_still);
    let mut uncounted = Vec::new();
    let mut account = None;
    let (effect, within) = with_tree(|tree| {
        if file == File::IoWeight {
            io::check_disk(data)?;
        }
        let effect = tree.write(id, file, data)?;
        let mut within = Vec::new();
        match effect {
            Effect::Nothing => {}
            Effect::Freeze => {
                within = processes_within(tree, id);
                within.retain(|process| process.membership().freeze(tree));
            }
            Effect::Kill => {
                within = processes_within(tree, id);
                within.retain(|process| process.membership().condemn(process.pid()));
            }
            Effect::Control(enabled, disabled) => {
                control(tree, id, (enabled, disabled), &process::cred());
                // Those that come to have it ask for nothing yet.
                if disabled.contains(Controllers::CPUSET) {
                    within = processes_within(tree, id);
                }
                if disabled.contains(Controllers::IO) {
                    let children = tree.children(id);
                    uncounted = children.iter().map(|(_, child)| child.id()).collect();
                }
            }
            Effect::Cpus => within = processes_within(tree, id),
            Effect::Cpu => tree.handle(id).cpu().configure(tree.cpu(id)),
            Effect::Memory => {
                account = tree.handle(id).memory();
                if let Some(account) = &account {
                    memory::configure(account, tree.memory(id));
                }
            }
            Effect::Reclaim(_) => account = tree.handle(id).memory(),
        }
        Ok::<_, Errno>((effect, within))
    })?;
    io::fold(&uncounted, id);
    drop(still);
    if let Some(account) = account {
        match effect {
            Effect::Reclaim(pages) => memory::reclaim_asked(&account, pages)?,
            _ => memory::enforce(&account),
        }
    }
    match effect {
        Effect::Cpus | Effect::Control(..) => grant_each(within),
        Effect::Kill => {
            for process in within {
                let _ = signal::send_process(&process, signal::info(Signal::SIGKILL, SI_KERNEL));
            }
        }
        _ => within.iter().for_each(|process| process.regroup()),
    }
    Ok(())
}

/// Has the groups directly below group `id`, whose files are to be those of
/// whoever has `cred`, controlled by the first of two sets of controllers
/// from now on, and no longer by the second. If `cpuset` is one of those,
/// [`grant_each`] must follow.
pub(crate) fn control(
    tree: &Tree,
    id: Id,
    (enabled, disabled): (Controllers, Controllers),
    cred: &Cred,
) {
    let children = tree.children(id);
    let changed = enabled.with(disabled);
    for (_, child) in &children {
        child.enabled(enabled, cred);
    }
    if changed.contains(Controllers::MEMORY) {
        let above = account(tree, id);
        let count = enabled.contains(Controllers::MEMORY);
        let before: Vec<_> = children
            .iter()
            .filter_map(|(_, child)| child.count_memory(count, above.clone()))
            .collect();
        for process in processes_within(tree, id) {
            process.charge(tree);
        }
        before.iter().for_each(|account| memory::close(account));
        io::charge(tree, id);
    } else if changed.contains(Controllers::IO) {
        for process in processes_within(tree, id) {
            process.charge(tree);
        }
        io::charge(tree, id);
    }
    if changed.contains(Controllers::CPU) {
        children.iter().for_each(|(_, child)| child.cpu().reset());
        for process in processes_within(tree, id) {
            process.place(tree);
        }
    }
}

/// Moves the process that `data` names, or one of its threads, to group
/// `id`. `doer`, who opened the file, must be one who may move
/// processes between the two groups: who may write the `cgroup.procs` of
/// the nearest group above both.
fn attach(id: Id, data: &[u8], doer: &Doer, thread: bool) -> Result<(), Errno> {
    let process = with_tree(|tree| {
        if tree.is_removed(id) {
            return Err(Errno::ENODEV);
        }
        let process = named(cgroup::member(data)?)?;
        let from = process.membership().group();
        check_move(tree, from, id, doer)?;
        // Threads of one process are in one group.
        if thread && from != id {
            return Err(Errno::EOPNOTSUPP);
        }
        if tree.cpus(from) != tree.cpus(id) {
            check_schedule(&process)?;
        }
        process.move_to(tree, id);
        Ok(process)
    })?;
    process.regroup();
    Ok(())
}

/// Whether the caller may give `process` other CPUs. `EPERM` if a thread of
/// it has a capability that the caller lacks.
fn check_schedule(process: &Process) -> Result<(), Errno> {
    let own = process::cred();
    let outranked = |thread: &process::Thread| own.is_outranked_by(&thread.own_cred());
    let refused = process.with_threads(|tasks| {
        let mut users = tasks.iter().filter_map(|task| task.user());
        users.any(outranked)
    });
    match refused {
        true => Err(Errno::EPERM),
        false => Ok(()),
    }
}

/// The process of the thread the caller knows as `tid`, or its own for 0.
fn named(tid: Pid) -> Result<Arc<Process>, Errno> {
    if tid == 0 {
        return Ok(process::current().process().clone());
    }
    let tid = process::named(tid).ok_or(Errno::ESRCH)?;
    process::find_any(tid).ok_or(Errno::ESRCH)
}

/// Whether `doer` may put a process of group `from` in group `to`, and
/// whether that may have any. `ENOENT` for a way out of its namespace, or
/// into that, when namespaces are handed groups.
fn check_move(tree: &Tree, from: Id, to: Id, doer: &Doer) -> Result<(), Errno> {
    let above = tree.handle(tree.common(from, to));
    above.permits_move(doer.cred)?;
    let inside = |id| tree.is_within(id, doer.from);
    if files::delegates() && !(inside(from) && inside(to)) {
        return Err(Errno::ENOENT);
    }
    tree.check_host(to)
}

/// Makes sure that the caller may start a process in the group whose
/// directory `file` has open, as `CLONE_INTO_CGROUP` asks, and keeps that
/// group until [`cgroup::Tree::started`]. The caller is in group `from`;
/// a new `thread` of it cannot be elsewhere.
pub fn start_into(
    tree: &mut Tree,
    file: &OpenFile,
    from: Id,
    thread: bool,
    doer: &Doer,
) -> Result<Start, Errno> {
    let dir = file.path().and_then(Dir::of).ok_or(Errno::EBADF)?;
    if tree.is_removed(dir.id()) {
        return Err(Errno::ENOENT);
    }
    dir.permits_move(doer.cred)?;
    check_move(tree, from, dir.id(), doer)?;
    if thread && from != dir.id() {
        return Err(Errno::EOPNOTSUPP);
    }
    tree.start(dir.id())
}

/// The right that moving processes takes of a group's `cgroup.procs`.
const MOVE: Access = Access::WRITE;
