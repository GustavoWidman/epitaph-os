//! `/proc/<pid>`: one directory per process.

use alloc::{format, string::String, sync::Arc, vec, vec::Vec};
use core::{
    fmt::Write,
    num::{IntErrorKind, ParseIntError},
    ops::Range,
    sync::atomic::Ordering,
};

use abi::{Errno, OpenFlags, Signal};
use cred::{Capability, Cred, Extent, IdKind, UserNs};
use vfs::{Access, FdTable, MountNs, OpenFile, Result};
use ::{
    cgroup::number as numeral,
    coredump::Filter,
    paged::Row,
    sched::{Rank, Scheduling},
};

use super::{
    memory::Sizes,
    mounts,
    text::{Lines, Piece},
    thread, Dir, File as ProcFile, Link as ProcLink, Node,
};
use crate::{
    cgroup,
    fs::nameless,
    mm::{user::Vma, VirtAddr, PAGE_SIZE},
    namespace::{self, Clock, Namespace, NetNs, PidNs, TimeNs},
    percpu,
    process::{self, capable, current, events_of, trace::access, Events, Mm, Pid, Process, Thread},
    sched::Task,
    syscall::numa,
    sysfs::device,
    terminal::job,
    time::user_hz_ticks,
};

/// The generated files of a process or thread directory.
#[derive(Clone, Copy)]
#[repr(u8)]
pub(super) enum File {
    Auxv,
    Cgroup,
    Children,
    Cmdline,
    Comm,
    CoreFilter,
    Cpuset,
    Environ,
    GidMap,
    Io,
    Limits,
    LoginUid,
    Maps,
    Mem,
    Mountinfo,
    Mounts,
    Mountstats,
    NumaMaps,
    OomScore,
    OomScoreAdj,
    PageMap,
    Personality,
    Schedstat,
    SessionId,
    Setgroups,
    Smaps,
    SmapsRollup,
    Stack,
    Stat,
    Statm,
    Status,
    Syscall,
    ThreadIo,
    ThreadStat,
    TimensOffsets,
    Timers,
    TimerSlack,
    UidMap,
    Wchan,
}

#[derive(Clone, Copy)]
#[repr(u8)]
pub(super) enum Link {
    Cwd,
    Exe,
    Root,
}

/// What an entry of `/proc/<pid>` is.
#[derive(Clone, Copy)]
enum Kind {
    File(File),
    Link(Link),
    Fds,
    FdInfos,
    Net,
    Namespaces,
    Tasks,
}

/// The entries of `/proc/<pid>`, in name order.
const ENTRIES: &[(&str, Kind)] = &[
    ("auxv", Kind::File(File::Auxv)),
    ("cgroup", Kind::File(File::Cgroup)),
    ("cmdline", Kind::File(File::Cmdline)),
    ("comm", Kind::File(File::Comm)),
    ("coredump_filter", Kind::File(File::CoreFilter)),
    ("cpuset", Kind::File(File::Cpuset)),
    ("cwd", Kind::Link(Link::Cwd)),
    ("environ", Kind::File(File::Environ)),
    ("exe", Kind::Link(Link::Exe)),
    ("fd", Kind::Fds),
    ("fdinfo", Kind::FdInfos),
    ("gid_map", Kind::File(File::GidMap)),
    ("io", Kind::File(File::Io)),
    ("limits", Kind::File(File::Limits)),
    ("loginuid", Kind::File(File::LoginUid)),
    ("maps", Kind::File(File::Maps)),
    ("mem", Kind::File(File::Mem)),
    ("mountinfo", Kind::File(File::Mountinfo)),
    ("mounts", Kind::File(File::Mounts)),
    ("mountstats", Kind::File(File::Mountstats)),
    ("net", Kind::Net),
    ("ns", Kind::Namespaces),
    ("numa_maps", Kind::File(File::NumaMaps)),
    ("oom_score", Kind::File(File::OomScore)),
    ("oom_score_adj", Kind::File(File::OomScoreAdj)),
    ("pagemap", Kind::File(File::PageMap)),
    ("personality", Kind::File(File::Personality)),
    ("root", Kind::Link(Link::Root)),
    ("schedstat", Kind::File(File::Schedstat)),
    ("sessionid", Kind::File(File::SessionId)),
    ("setgroups", Kind::File(File::Setgroups)),
    ("smaps", Kind::File(File::Smaps)),
    ("smaps_rollup", Kind::File(File::SmapsRollup)),
    ("stack", Kind::File(File::Stack)),
    ("stat", Kind::File(File::Stat)),
    ("statm", Kind::File(File::Statm)),
    ("status", Kind::File(File::Status)),
    ("syscall", Kind::File(File::Syscall)),
    ("task", Kind::Tasks),
    ("timens_offsets", Kind::File(File::TimensOffsets)),
    ("timers", Kind::File(File::Timers)),
    ("timerslack_ns", Kind::File(File::TimerSlack)),
    ("uid_map", Kind::File(File::UidMap)),
    ("wchan", Kind::File(File::Wchan)),
];

/// The entries of `/proc/<pid>/task/<tid>` that are not those of
/// `/proc/<pid>`, or say something else.
const THREAD_ENTRIES: &[(&str, Kind)] = &[
    ("children", Kind::File(File::Children)),
    ("io", Kind::File(File::ThreadIo)),
    ("stat", Kind::File(File::ThreadStat)),
];

impl Kind {
    /// Whether only a process has the entry, and no thread alone.
    fn is_of_process(self) -> bool {
        use File::{CoreFilter, Mountstats, TimensOffsets, TimerSlack, Timers};
        matches!(
            self,
            Kind::Tasks | Kind::File(CoreFilter | Mountstats | TimerSlack | Timers | TimensOffsets)
        )
    }
}

/// Whose entries a directory has.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Scope {
    Process,
    /// A thread alone.
    Thread,
}

fn names(pid: Pid, scope: Scope) -> impl Iterator<Item = (&'static str, Node)> {
    let alone = scope == Scope::Thread;
    let own = if alone { THREAD_ENTRIES } else { &[] };
    let replaced = move |name: &str| own.iter().any(|(entry, _)| *entry == name);
    ENTRIES
        .iter()
        .filter(move |(name, kind)| !(alone && (replaced(name) || kind.is_of_process())))
        .chain(own)
        .map(move |&(name, kind)| {
            let node = match kind {
                Kind::File(file) => Node::File(ProcFile::Pid(pid, file)),
                Kind::Link(link) => Node::Link(ProcLink::Pid(pid, link)),
                Kind::Fds => Node::Dir(Dir::Fds(pid)),
                Kind::FdInfos => Node::Dir(Dir::FdInfos(pid)),
                Kind::Net => Node::Dir(Dir::Net(pid)),
                Kind::Namespaces => Node::Dir(Dir::Namespaces(pid)),
                Kind::Tasks => Node::Dir(Dir::Tasks(pid)),
            };
            (name, node)
        })
}

pub(super) fn lookup(pid: Pid, scope: Scope, name: &[u8]) -> Result<Node> {
    names(pid, scope)
        .find(|(entry, _)| entry.as_bytes() == name)
        .map(|(_, node)| node)
        .ok_or(Errno::ENOENT)
}

pub(super) fn entries(pid: Pid, scope: Scope) -> impl Iterator<Item = (Vec<u8>, Node)> {
    names(pid, scope).map(|(name, node)| (name.as_bytes().to_vec(), node))
}

fn process(pid: Pid) -> Result<Arc<Process>> {
    process::find_any(pid).ok_or(Errno::ENOENT)
}

/// The ids of the threads of `process`: those that live, and its own, which
/// stays when its first thread ends.
pub(super) fn tids(process: &Process) -> Vec<Pid> {
    let living: Row<Pid> = process.with_threads(|threads| {
        let threads = threads.iter().filter_map(|task| task.user());
        threads.map(Thread::tid).collect()
    });
    let mut tids: Vec<Pid> = living.iter().copied().collect();
    if !tids.contains(&process.pid()) {
        tids.insert(0, process.pid());
    }
    tids
}

/// The thread `pid` of `process`. Once the first thread has ended, another
/// speaks for the process.
fn speaker(process: &Process, pid: Pid) -> Option<Arc<Task>> {
    let first = || process.with_threads(|threads| threads.first().cloned());
    let found = process.thread(pid);
    found.or_else(|| (pid == process.pid()).then(first)?)
}

/// The number in `view` of `pid`, which is `process` or one of its threads.
fn number(process: &Process, pid: Pid, view: &PidNs) -> Pid {
    match pid == process.pid() {
        true => process.identity().shown(view),
        false => view.shown(pid),
    }
}

fn with_task<R>(pid: Pid, f: impl FnOnce(&Arc<Process>, &Arc<Task>) -> Result<R>) -> Result<R> {
    let process = process(pid)?;
    f(&process, &speaker(&process, pid).ok_or(Errno::ENOENT)?)
}

pub(super) fn with_thread<R>(
    pid: Pid,
    f: impl FnOnce(&Arc<Process>, &Thread) -> Result<R>,
) -> Result<R> {
    with_task(pid, |process, task| {
        f(process, task.user().ok_or(Errno::ENOENT)?)
    })
}

/// The network namespace of the process.
pub(super) fn net(pid: Pid) -> Result<NetNs> {
    with_thread(pid, |_, thread| {
        let namespaces = thread.live_namespaces().ok_or(Errno::ENOENT)?;
        Ok(namespaces.net.clone())
    })
}

/// [`with_thread`], for what a process shows only to who may look into
/// it. The rest of the system asks again at every use, as the process may
/// have become someone else's since.
fn inspect<R>(pid: Pid, f: impl Fn(&Arc<Process>, &Thread) -> Result<R>) -> Result<R> {
    with_thread(pid, |process, thread| {
        access::within_program(process, || {
            process.check_inspect()?;
            f(process, thread)
        })
    })
}

/// Whether the caller may open `file` of process `pid`: who administers a
/// user namespace says whether its members choose their groups. The files
/// about its memory ask as they take hold of that: see [`mm_for`].
pub(super) fn check_open(pid: Pid, file: File, access: Access) -> Result<()> {
    match file {
        File::Setgroups if access.contains(Access::WRITE) => process::cred()
            .require_in(&process(pid)?.cred().user_ns, Capability::SysAdmin)
            .map_err(|_| Errno::EACCES),
        _ => Ok(()),
    }
}

/// The permissions of `file`.
pub(super) fn permissions(file: File) -> u32 {
    match file {
        File::Mem => 0o600,
        File::Auxv
        | File::Environ
        | File::Io
        | File::Mountstats
        | File::PageMap
        | File::Personality
        | File::Stack
        | File::Syscall
        | File::ThreadIo => 0o400,
        File::TimerSlack => 0o666,
        file if writable(file) => 0o644,
        _ => 0o444,
    }
}

/// The memory of `pid`, for who may open `file`, which is about it. `ESRCH`
/// if it has none. A program sees its own, and one that measures the whole
/// system may read about that of any.
pub(super) fn mm_for(pid: Pid, file: File) -> Result<Arc<Mm>> {
    let reach = |process: &Arc<Process>, thread: &Thread| {
        let mm = thread.live_mm().ok_or(Errno::ESRCH)?;
        if Arc::ptr_eq(&mm, &current().thread().mm()) {
            return Ok(mm);
        }
        match file {
            File::Mem => thread::check_trace(process, thread).map_err(|_| Errno::EACCES)?,
            _ if capable(Capability::Perfmon) || capable(Capability::SysAdmin) => {}
            _ => process.check_inspect()?,
        }
        Ok(mm)
    };
    let gone = |err| match err {
        Errno::ENOENT => Errno::ESRCH,
        err => err,
    };
    let process = process(pid).map_err(gone)?;
    access::within_program(&process, || with_thread(pid, reach)).map_err(gone)
}

/// The memory policy of thread `pid`, as `numa_maps` tells it.
pub(super) fn policy(pid: Pid) -> Result<String> {
    with_thread(pid, |_, thread| {
        Ok(numa::policy_text(thread.policy.load(Ordering::Relaxed)))
    })
}

fn mm(pid: Pid) -> Result<Arc<Mm>> {
    with_thread(pid, |_, thread| thread.live_mm().ok_or(Errno::ENOENT))
}

pub(super) fn files(pid: Pid) -> Result<Arc<FdTable>> {
    with_thread(pid, |_, thread| thread.live_files().ok_or(Errno::ENOENT))
}

/// `ENOENT` if the process has no descriptor `fd`. A name that a file of the
/// last kernel had is there while the files come, as the table gets them once
/// all are open.
pub(super) fn need_descriptor(pid: Pid, fd: i32) -> Result<()> {
    let files = files(pid)?;
    if process::rest::is_opening() {
        return Ok(());
    }
    files.get(fd).map(|_| ()).map_err(|_| Errno::ENOENT)
}

/// What the process sees as the root.
fn root(pid: Pid) -> Result<vfs::Path> {
    with_thread(pid, |_, thread| {
        thread.live_fs().map(|fs| fs.root()).ok_or(Errno::ENOENT)
    })
}

/// The mount namespace of the process. `EINVAL` once it has left it.
fn mounts(pid: Pid) -> Result<Arc<MountNs>> {
    let namespaces = with_thread(pid, |_, thread| Ok(thread.live_namespaces()));
    let namespaces = namespaces.ok().flatten().ok_or(Errno::EINVAL)?;
    Ok(namespaces.mounts.clone())
}

/// How often the mounts that the process sees have changed, as long as it is
/// there.
pub(super) fn mount_changes(pid: Pid) -> Option<u64> {
    mounts(pid).ok().map(|mounts| mounts.changes())
}

/// The time namespace of the children of the process, whose clocks it may
/// set.
fn time_for_children(pid: Pid) -> Result<Arc<TimeNs>> {
    with_thread(pid, |_, thread| {
        let namespaces = thread.live_namespaces().ok_or(Errno::ESRCH)?;
        Ok(namespaces.time_for_children.clone())
    })
}

/// The links of `/proc/<pid>/ns`.
pub(super) fn namespace_links(pid: Pid) -> Vec<(&'static str, Node)> {
    namespace::LINKS
        .iter()
        .enumerate()
        .map(|(index, name)| (*name, Node::Link(ProcLink::Namespace(pid, index))))
        .collect()
}

/// The namespace that link `index` of `/proc/<pid>/ns` stands for, for who
/// may look into the process. One that has ended has its user and pid
/// namespaces left.
pub(super) fn namespace(pid: Pid, index: usize) -> Result<Namespace> {
    let process = process(pid)?;
    process.check_inspect()?;
    let task = speaker(&process, pid);
    let thread = task.as_ref().and_then(|task| task.user());
    let cred = thread.map_or_else(|| process.cred(), Thread::own_cred);
    let left = match thread.and_then(Thread::live_namespaces) {
        Some(namespaces) => Some(namespaces.link(index, &process, &cred)),
        None => namespace::link_of_ended(index, &process, &cred),
    };
    left.ok_or(Errno::ENOENT)
}

/// What the caller sees as the root, to name paths from.
pub(super) fn caller_root() -> vfs::Path {
    current().thread().fs().root()
}

pub(super) fn readlink(pid: Pid, link: Link) -> Result<Vec<u8>> {
    link_text(&link_target(pid, link)?)
}

/// The file that `link` of process `pid` stands for.
pub(super) fn link_target(pid: Pid, link: Link) -> Result<vfs::Path> {
    inspect(pid, |_, thread| {
        match link {
            Link::Cwd => thread.live_fs().map(|fs| fs.cwd()),
            Link::Root => thread.live_fs().map(|fs| fs.root()),
            Link::Exe => thread
                .live_mm()
                .and_then(|mm| mm.with(|space| space.image().exe.as_deref().cloned())),
        }
        .ok_or(Errno::ENOENT)
    })
}

/// What a link that leads to `path` reads. `ENAMETOOLONG` for more than a
/// call takes as a path.
fn link_text(path: &vfs::Path) -> Result<Vec<u8>> {
    let name = path_name(path, &caller_root());
    match name.len() < vfs::PATH_MAX {
        true => Ok(name),
        false => Err(Errno::ENAMETOOLONG),
    }
}

pub(super) fn path_name(path: &vfs::Path, root: &vfs::Path) -> Vec<u8> {
    let mut name = path.name_from(root);
    if path.is_unlinked() {
        name.extend_from_slice(b" (deleted)");
    }
    name
}

fn open_file(pid: Pid, fd: i32) -> Result<Arc<OpenFile>> {
    let files = inspect(pid, |_, thread| thread.live_files().ok_or(Errno::ENOENT))?;
    files.get(fd).map_err(|_| Errno::ENOENT)
}

/// The file open as `fd` in process `pid`, for who opens it again. `ENXIO`
/// for one that has no path and cannot be opened again either.
pub(super) fn fd_file(pid: Pid, fd: i32) -> Result<vfs::Path> {
    let file = open_file(pid, fd)?;
    match file.path() {
        Some(path) => Ok(path.clone()),
        None => nameless::location(&file).ok_or(Errno::ENXIO),
    }
}

pub(super) fn fd_target(pid: Pid, fd: i32) -> Result<Vec<u8>> {
    let file = open_file(pid, fd)?;
    match file.path() {
        Some(path) => link_text(path),
        None => Ok(file.anonymous_name()),
    }
}

pub(super) fn check_fdinfo(pid: Pid) -> Result<()> {
    process(pid)?.check_inspect()
}

pub(super) fn fdinfo(pid: Pid, fd: i32) -> Result<Vec<u8>> {
    let (files, personality) = inspect(pid, |process, thread| {
        let files = thread.live_files().ok_or(Errno::ENOENT)?;
        Ok((files, process.personality()))
    })?;
    let file = files.get(fd).map_err(|_| Errno::ENOENT)?;
    let mut flags = crate::locks::leases::flags(&file);
    if files.cloexec(fd) == Ok(true) {
        flags |= OpenFlags::O_CLOEXEC;
    }
    let mut out = Lines::default();
    let _ = file.fdinfo(flags.encode(personality), &mut out);
    out.into_bytes()
}

/// [`with_task`], for what only who could trace the thread may see.
fn traceable<R>(pid: Pid, f: impl Fn(&Arc<Process>, &Arc<Task>) -> Result<R>) -> Result<R> {
    with_task(pid, |process, task| {
        access::within_program(process, || {
            thread::check_trace(process, task.user().ok_or(Errno::ENOENT)?)?;
            f(process, task)
        })
    })
}

/// Writes a piece of `file`, which is a table of the mounts that `pid` sees.
pub(super) fn write_mounts(pid: Pid, file: File, piece: &mut Piece) -> Result<()> {
    let (mounts, root) = (mounts(pid)?, root(pid)?);
    match file {
        File::Mountinfo => mounts::info(&mounts, &root, piece),
        File::Mountstats => mounts::stats(&mounts, &root, piece),
        _ => mounts::table(&mounts, &root, piece),
    }
    Ok(())
}

/// What `file` of process or thread `pid` says, with processes as `view`
/// numbers them.
pub(super) fn read(pid: Pid, file: File, view: &PidNs, opener: &Cred) -> Result<Vec<u8>> {
    match file {
        File::Children => with_task(pid, |process, task| {
            let mut out = Lines::default();
            for number in process.children_of(task, view)? {
                if number != 0 {
                    let _ = write!(out, "{number} ");
                }
            }
            out.into_bytes()
        }),
        File::Io => inspect(pid, |process, _| Ok(io(process.usage().events))),
        File::ThreadIo => with_task(pid, |process, task| {
            access::within_program(process, || {
                process.check_inspect()?;
                Ok(io(events_of(task)))
            })
        }),
        File::Limits => Ok(thread::limits(&*process(pid)?).into_bytes()),
        File::LoginUid | File::SessionId => {
            let login = process(pid)?.login(pid)?;
            let value = match file {
                File::LoginUid => opener.user_ns.local_uid(login.uid).unwrap_or(u32::MAX),
                _ => login.session,
            };
            Ok(format!("{value}").into_bytes())
        }
        // These have openings of their own.
        File::Auxv
        | File::Cmdline
        | File::Environ
        | File::Maps
        | File::Mem
        | File::NumaMaps
        | File::PageMap
        | File::Smaps
        | File::SmapsRollup => Err(Errno::EIO),
        File::Personality => traceable(pid, |_, task| {
            let thread = task.user().ok_or(Errno::ENOENT)?;
            let persona = thread.persona.load(Ordering::Relaxed);
            Ok(format!("{persona:08x}\n").into_bytes())
        }),
        File::Stack => {
            // Being allowed to trace the thread is not enough: this is about
            // the kernel.
            (opener.require(Capability::SysAdmin)).map_err(|_| Errno::EACCES)?;
            traceable(pid, |process, task| Ok(thread::stack(process, task))).map(String::into_bytes)
        }
        File::Syscall => traceable(pid, |process, task| {
            Ok(thread::syscall(process, task).into_bytes())
        }),
        // The task's time on a CPU, its waits in run queues, and the runs
        // that ended a wait.
        File::Schedstat => with_task(pid, |_, task| {
            let (waited, runs) = task.queue_waits();
            let ran = task.time_charged().ran;
            Ok(format!("{ran} {waited} {runs}\n").into_bytes())
        }),
        File::Wchan => with_task(pid, |process, task| {
            Ok(match process.check_inspect() {
                Ok(()) => thread::wait_channel(process, task).into_bytes(),
                Err(_) => b"0".to_vec(),
            })
        }),
        File::Cgroup => {
            let mut text = b"0::".to_vec();
            text.extend(cgroup::path_of(&*process(pid)?)?);
            text.push(b'\n');
            Ok(text)
        }
        File::Cpuset => {
            let mut text = cgroup::cpuset_of(&*process(pid)?)?;
            text.push(b'\n');
            Ok(text)
        }
        File::Comm => {
            let process = process(pid)?;
            let mut comm = comm(&process, process.thread(pid).as_ref());
            comm.push(b'\n');
            Ok(comm)
        }
        File::CoreFilter => {
            let Some(mm) = process(pid)?.memory() else {
                return Ok(Vec::new());
            };
            Ok(format!("{:08x}\n", mm.core.filter().0).into_bytes())
        }
        File::Mountinfo | File::Mounts | File::Mountstats => Err(Errno::EIO),
        File::OomScore => {
            let score = cgroup::memory::score(&*process(pid)?);
            Ok(format!("{score}\n").into_bytes())
        }
        File::OomScoreAdj => Ok(format!("{}\n", process(pid)?.oom.get()).into_bytes()),
        File::UidMap => id_map(pid, IdKind::User, &opener.user_ns).map(String::into_bytes),
        File::GidMap => id_map(pid, IdKind::Group, &opener.user_ns).map(String::into_bytes),
        File::Setgroups => {
            let says = match process(pid)?.cred().user_ns.allows_setgroups() {
                true => "allow\n",
                false => "deny\n",
            };
            Ok(says.into())
        }
        File::Stat => stat(pid, Scope::Process, view),
        File::ThreadStat => stat(pid, Scope::Thread, view),
        File::Statm => {
            let sizes = mm(pid).map(|mm| Sizes::of(&mm)).unwrap_or_default();
            Ok(sizes.statm().into_bytes())
        }
        File::Status => status(pid, view, &opener.user_ns),
        File::TimensOffsets => Ok(time_for_children(pid)?.offsets().into_bytes()),
        File::Timers => {
            let mut out = Lines::default();
            process(pid)?.show_timers(&mut out);
            out.into_bytes()
        }
        File::TimerSlack => with_slack(pid, |task| {
            let slack = task.user().map_or(0, |thread| thread.timer_slack.get());
            Ok(format!("{slack}\n").into_bytes())
        }),
    }
}

/// Whether `file` takes writes.
pub(super) fn writable(file: File) -> bool {
    matches!(
        file,
        File::Comm
            | File::CoreFilter
            | File::LoginUid
            | File::OomScoreAdj
            | File::UidMap
            | File::GidMap
            | File::Setgroups
            | File::TimensOffsets
            | File::TimerSlack
    )
}

/// A map between the ids of the process's user namespace and those of
/// `reader`.
fn id_map(pid: Pid, kind: IdKind, reader: &UserNs) -> Result<String> {
    let ns = process(pid)?.cred().user_ns.clone();
    let mut out = String::new();
    for Extent {
        inside,
        outside,
        count,
    } in ns.shown_map(kind, reader)
    {
        let _ = writeln!(out, "{inside:>10} {outside:>10} {count:>10}");
    }
    Ok(out)
}

/// Lets `f` at a process whose first thread the caller is, or whose user
/// namespace it may set priorities in.
fn with_slack<R>(pid: Pid, f: impl FnOnce(&Task) -> Result<R>) -> Result<R> {
    with_task(pid, |process, task| {
        if !Arc::ptr_eq(task, current().task()) {
            process::cred().require_in(&process.cred().user_ns, Capability::SysNice)?;
        }
        f(task)
    })
}

/// Who writes to a file, and where.
pub(super) struct Writing<'a> {
    pub opener: &'a Cred,
    pub offset: u64,
}

/// Writes `data` to a [`writable`] file.
pub(super) fn write(pid: Pid, file: File, data: &[u8], writing: Writing) -> Result<()> {
    // What says who the members of a namespace are comes in one piece.
    let whole = |room: usize| match writing.offset == 0 && data.len() < room {
        true => Ok(process(pid)?.cred().user_ns.clone()),
        false => Err(Errno::EINVAL),
    };
    let map = |kind| whole(PAGE_SIZE)?.set_map(kind, data, writing.opener, &process::cred());
    match file {
        File::TimensOffsets => {
            whole(PAGE_SIZE)?;
            time_for_children(pid)?.set_offsets(data, writing.opener)
        }
        File::LoginUid => {
            let caller = current();
            let target = caller.process().thread(pid);
            if !target.is_some_and(|task| Arc::ptr_eq(&task, caller.task())) {
                return Err(Errno::EPERM);
            }
            if writing.offset != 0 {
                return Err(Errno::EINVAL);
            }
            let ns = &writing.opener.user_ns;
            let uid = match loginuid(data)? {
                u32::MAX => u32::MAX,
                uid => ns.global_uid(uid).ok_or(Errno::EINVAL)?,
            };
            caller.set_loginuid(uid)
        }
        File::UidMap => map(IdKind::User),
        File::GidMap => map(IdKind::Group),
        File::Setgroups => {
            let ns = whole(8)?;
            match numeral::trimmed(data)? {
                "allow" => ns.set_allows_setgroups(true),
                "deny" => ns.set_allows_setgroups(false),
                _ => Err(Errno::EINVAL),
            }
        }
        // Only a process itself says what its threads are called.
        File::Comm => with_thread(pid, |process, thread| {
            if !Arc::ptr_eq(process, current().process()) {
                return Err(Errno::EINVAL);
            }
            thread.set_comm(data);
            Ok(())
        }),
        File::TimerSlack => {
            let slack = unsigned(data)?;
            with_slack(pid, |task| {
                if let Some(thread) = task.user() {
                    thread.timer_slack.set(slack);
                    thread
                        .timer_slack
                        .follow(task.scheduling().policy.is_realtime());
                }
                Ok(())
            })
        }
        File::CoreFilter => {
            let filter = Filter::parse(data).ok_or(Errno::EINVAL)?;
            let mm = process(pid)?.memory().ok_or(Errno::ESRCH)?;
            mm.core.set_filter(filter);
            Ok(())
        }
        File::OomScoreAdj => {
            let value = numeral::int(numeral::trimmed(data)?)?;
            process(pid)?
                .oom
                .set(value, capable(Capability::SysResource))
        }
        _ => Err(Errno::EINVAL),
    }
}

/// Linux's `kstrtou32_from_user` copies room for a sign, 32 binary
/// digits and a newline. For loginuid it takes the digits in decimal.
fn loginuid(data: &[u8]) -> Result<u32> {
    let number = unsigned(&data[..data.len().min(34)])?;
    u32::try_from(number).map_err(|_| Errno::ERANGE)
}

/// A decimal number as `kstrtoull` reads it.
fn unsigned(data: &[u8]) -> Result<u64> {
    let data = data.split(|&byte| byte == 0).next().unwrap_or_default();
    let data = data.strip_suffix(b"\n").unwrap_or(data);
    let text = core::str::from_utf8(data).map_err(|_| Errno::EINVAL)?;
    text.parse().map_err(|err: ParseIntError| match err.kind() {
        IntErrorKind::PosOverflow => Errno::ERANGE,
        _ => Errno::EINVAL,
    })
}

/// Reads the arguments of `pid` at `offset`. A process that ends has none.
pub(super) fn read_arguments(pid: Pid, offset: u64, buf: &mut [u8]) -> usize {
    mm(pid).map_or(0, |mm| read_strings(&mm, File::Cmdline, offset, buf))
}

/// Reads the arguments or the environment in `mm`, whichever `file` is, at
/// `offset` from the memory as it is now: as much as fits in `buf` up to the
/// first page that is gone. Arguments that do not end in a zero have a title
/// written over them, as `setproctitle` does: see [`title`].
pub(super) fn read_strings(mm: &Mm, file: File, offset: u64, buf: &mut [u8]) -> usize {
    let (args, env) = mm.with(|space| (space.image().args.clone(), space.image().env.clone()));
    // Where a title ends that goes on into the environment.
    let end = match env.start == args.end && env.end >= env.start {
        true => env.end,
        false => args.end,
    };
    let strings = match file {
        File::Environ => env,
        _ => args,
    };
    if matches!(file, File::Cmdline) && !strings.is_empty() {
        let mut last = [0];
        if copy(mm, strings.end - 1, &mut last) == 1 && last != [0] {
            let title = title(mm, strings.start..end);
            let rest = usize::try_from(offset).ok();
            let rest = rest.and_then(|offset| title.get(offset..));
            let rest = rest.unwrap_or_default();
            let len = rest.len().min(buf.len());
            buf[..len].copy_from_slice(&rest[..len]);
            return len;
        }
    }
    let start = strings.start.saturating_add(offset);
    let len = strings.end.saturating_sub(start).min(buf.len() as u64);
    copy(mm, start, &mut buf[..len as usize])
}

/// The title that a program wrote to `place`, its arguments and what of the
/// environment is right behind them: up to the first zero and with that, and
/// a page at most.
fn title(mm: &Mm, place: Range<u64>) -> Vec<u8> {
    let len = place.end.saturating_sub(place.start);
    let mut text = vec![0; len.min(PAGE_SIZE as u64) as usize];
    let len = copy(mm, place.start, &mut text);
    text.truncate(len);
    if let Some(end) = text.iter().position(|&byte| byte == 0) {
        text.truncate(end + 1);
    }
    text
}

/// Copies the memory at `start` to `buf`, up to the first page that is gone
/// or of a file, and returns how much that is. Whoever lists the processes
/// must not wait for a page that another program's file may never give.
fn copy(mm: &Mm, start: u64, buf: &mut [u8]) -> usize {
    mm.by_page(start, buf.len(), |space, at, part| {
        let at = VirtAddr::new(at);
        if !space.vma_at(at).is_some_and(Vma::is_anonymous) {
            return Err(Errno::EFAULT);
        }
        space.copy_from_user(at, &mut buf[part])
    })
}

/// The name of `task`, or the one that the first thread of `process` left.
fn comm(process: &Process, task: Option<&Arc<Task>>) -> Vec<u8> {
    let thread = task.and_then(|task| task.user());
    thread.map_or_else(|| process.comm(), Thread::comm)
}

/// `/proc/<pid>/io`.
fn io(events: Events) -> Vec<u8> {
    let io = events.io;
    format!(
        "rchar: {}\nwchar: {}\nsyscr: {}\nsyscw: {}\n\
         read_bytes: {}\nwrite_bytes: {}\ncancelled_write_bytes: {}\n",
        io.read, io.written, io.reads, io.writes, io.disk_read, io.disk_written, io.cancelled
    )
    .into_bytes()
}

/// `stat` of a process, or of one thread alone. Every process has this much
/// to show, one that has ended too.
fn stat(pid: Pid, scope: Scope, view: &PidNs) -> Result<Vec<u8>> {
    let process = &process(pid)?;
    let own_task = process.thread(pid);
    let task = speaker(process, pid);
    let thread = task.as_ref().and_then(|task| task.user());
    let mm = thread.and_then(Thread::live_mm);
    let group = process.group();
    let threads = process.with_threads(|threads| threads.len().max(1));
    let scheduling = task.as_ref().map(|task| task.scheduling());
    let scheduling = scheduling.unwrap_or(Scheduling::DEFAULT);
    let (nice, realtime) = (i32::from(scheduling.nice), i32::from(scheduling.priority));
    // With what it is lent, unlike the last fields.
    let rank = task.as_ref().map_or(Rank::ORDINARY, |task| task.rank());
    let cpu = task.as_ref().map_or(0, |task| task.cpu());
    let sizes = mm.as_deref().map(Sizes::of).unwrap_or_default();
    let resident = sizes.resident();
    // Where a process keeps things is not for everyone to know.
    let (args, env) = match (process.check_inspect(), &mm) {
        (Ok(()), Some(mm)) => {
            mm.with(|space| (space.image().args.clone(), space.image().env.clone()))
        }
        _ => (0..0, 0..0),
    };
    let started = match thread {
        Some(thread) if pid != process.pid() => thread.started,
        _ => process.started,
    };
    let start = user_hz_ticks(Clock::Boottime.shown(started.as_nanos()));
    let exit_signal = Signal::SIGCHLD.0;
    let own = match (scope, &task, thread) {
        (Scope::Thread, Some(task), Some(thread)) => thread.usage(task),
        _ => process.usage(),
    };
    let children = process.children_usage();
    let (terminal, foreground) = match job::of(process) {
        Some(terminal) => {
            let (dev, foreground) = terminal.dev_and_foreground();
            (dev.encode(), view.shown(foreground))
        }
        None => (0, -1),
    };
    let mut out = Lines::default();
    let _ = write!(out, "{} (", number(process, pid, view));
    out.push_bytes(&comm(process, own_task.as_ref()));
    let _ = write!(
        out,
        ") {} {} {} {} {terminal} {foreground} {} {} {} {} {} {} {} {} {} {} {nice} {threads} 0 {start} {} {resident}",
        thread::state(process, own_task.as_ref()).0,
        process.ppid(view),
        view.shown(group.pgid),
        view.shown(group.sid),
        process.task_flags(pid),
        own.events.faults.minor,
        children.events.faults.minor,
        own.events.faults.major,
        children.events.faults.major,
        user_hz_ticks(own.time.user),
        user_hz_ticks(own.time.system),
        user_hz_ticks(children.time.user),
        user_hz_ticks(children.time.system),
        match rank.priority() {
            0 => 20 + nice,
            priority => -1 - i32::from(priority),
        },
        sizes.mapped * PAGE_SIZE as u64,
    );
    let _ = writeln!(
        out,
        " {} 0 0 0 0 0 0 0 0 0 0 0 0 {exit_signal} {cpu} {realtime} {} 0 0 0 0 0 0 {} {} {} {} 0",
        u64::MAX,
        scheduling.policy.number(),
        args.start,
        args.end,
        env.start,
        env.end,
    );
    out.into_bytes()
}

/// Like [`stat`], for a process that has ended too, without what went then.
/// Users and groups go by the names that `names` has for them.
fn status(pid: Pid, view: &PidNs, names: &UserNs) -> Result<Vec<u8>> {
    let process = &process(pid)?;
    let own_task = process.thread(pid);
    let task = speaker(process, pid);
    let thread = task.as_ref().and_then(|task| task.user());
    let switches = task
        .as_ref()
        .map(|task| task.switches())
        .unwrap_or_default();
    let cpus = percpu::online();
    let cpus = task
        .as_ref()
        .map_or(cpus, |task| task.affinity().intersect(cpus));
    let cred = thread.map_or_else(|| process.cred(), Thread::own_cred);
    let group = process.group();
    let threads = process.with_threads(|threads| threads.len().max(1));
    let memory = thread
        .and_then(Thread::live_mm)
        .map(|mm| Sizes::of(&mm).status());
    let memory = memory.unwrap_or_default();
    let blocked = thread.map_or(0, |thread| thread.with_signals(|signals| signals.mask));
    let handlers = process.signal_handlers();
    let (ignored, caught) = (handlers.ignored(), handlers.caught());
    let tracer = thread.map_or(0, |thread| thread.trace().tracer_pid(view));
    let (pending, shared) = thread.map_or((0, 0), Thread::pending_sets);
    let (queued, queue_limit) = process.signal_queue();
    let numbers = |pid: Pid| {
        let numbers = process.pid_ns().numbers_from(view, pid).into_iter();
        let numbers: Vec<String> = numbers.map(|number| format!("{number}")).collect();
        numbers.join("\t")
    };
    let uids = [cred.uid, cred.euid, cred.suid, cred.fsuid].map(|id| names.shown_uid(id));
    let gids = [cred.gid, cred.egid, cred.sgid, cred.fsgid].map(|id| names.shown_gid(id));
    let umask = thread.and_then(Thread::live_fs);
    let umask = umask.map(|fs| format!("Umask:\t{:04o}\n", fs.umask()));
    let umask = umask.unwrap_or_default();
    let files = thread.and_then(Thread::live_files);
    let fd_size = files.map_or(0, |files| files.reach().max(64));
    let mut out = Lines::default();
    out.push("Name:\t");
    // No name of a process makes a line of its own here.
    for &byte in &comm(process, own_task.as_ref()) {
        match byte {
            b'\n' => out.push("\\n"),
            b'\\' => out.push("\\\\"),
            byte => out.push_bytes(&[byte]),
        }
    }
    let _ = write!(
        out,
        "\n\
         {umask}\
         State:\t{}\n\
         Tgid:\t{}\n\
         Ngid:\t0\n\
         Pid:\t{}\n\
         PPid:\t{}\n\
         TracerPid:\t{tracer}\n\
         Uid:\t{}\t{}\t{}\t{}\n\
         Gid:\t{}\t{}\t{}\t{}\n\
         FDSize:\t{fd_size}\n\
         Groups:\t",
        thread::state(process, own_task.as_ref()).1,
        number(process, process.pid(), view),
        number(process, pid, view),
        process.ppid(view),
        uids[0],
        uids[1],
        uids[2],
        uids[3],
        gids[0],
        gids[1],
        gids[2],
        gids[3],
    );
    for &gid in cred.groups.iter() {
        let _ = write!(out, "{} ", names.shown_gid(gid));
    }
    let _ = write!(
        out,
        "\n\
         NStgid:\t{}\n\
         NSpid:\t{}\n\
         NSpgid:\t{}\n\
         NSsid:\t{}\n\
         {memory}\
         CoreDumping:\t{}\n\
         Threads:\t{threads}\n\
         SigQ:\t{queued}/{queue_limit}\n\
         SigPnd:\t{pending:016x}\n\
         ShdPnd:\t{shared:016x}\n\
         SigBlk:\t{blocked:016x}\n\
         SigIgn:\t{ignored:016x}\n\
         SigCgt:\t{caught:016x}\n\
         CapInh:\t{:016x}\n\
         CapPrm:\t{:016x}\n\
         CapEff:\t{:016x}\n\
         CapBnd:\t{:016x}\n\
         CapAmb:\t{:016x}\n\
         NoNewPrivs:\t{}\n\
         Seccomp:\t{}\n\
         Seccomp_filters:\t{}\n\
         Speculation_Store_Bypass:\t{}\n\
         SpeculationIndirectBranch:\t{}\n\
         Cpus_allowed:\t{}\
         Cpus_allowed_list:\t{}\
         Mems_allowed:\t1\n\
         Mems_allowed_list:\t0\n\
         voluntary_ctxt_switches:\t{}\n\
         nonvoluntary_ctxt_switches:\t{}\n",
        numbers(process.pid()),
        numbers(pid),
        numbers(group.pgid),
        numbers(group.sid),
        u8::from(process.dumps_core()),
        cred.inheritable.bits(),
        cred.permitted.bits(),
        cred.effective.bits(),
        cred.bounding.bits(),
        cred.ambient.bits(),
        u8::from(thread.is_some_and(Thread::no_new_privs)),
        thread.map_or(0, |thread| thread.seccomp_mode() as u8),
        thread.map_or(0, Thread::seccomp_filter_count),
        thread.map_or("unknown", |thread| thread.store_bypass.name()),
        thread.map_or("unknown", |thread| thread.branches.name()),
        // Both end the line.
        device::mask(cpus),
        device::list(cpus),
        switches.voluntary,
        switches.involuntary,
    );
    out.into_bytes()
}
