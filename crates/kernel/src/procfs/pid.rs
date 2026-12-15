//! `/proc/<pid>`: one directory per process.

use alloc::{format, string::String, sync::Arc, vec, vec::Vec};
use core::fmt::Write;

use abi::{Errno, OpenFlags, Signal};
use cred::{Capability, Cred, Extent, IdKind};
use vfs::{Access, FdTable, MountNs, OpenFile, Result};
use ::{cgroup::number, sched::Scheduling};

use super::{
    memory::{self, Sizes},
    mounts, Dir, File as ProcFile, Link as ProcLink, Node,
};
use crate::{
    cgroup,
    mm::{VirtAddr, PAGE_SIZE},
    namespace::{self, Namespace, NetNs, PidNs, TimeNs},
    pipe,
    process::{self, capable, current, Life, Mm, Pid, Process, Thread},
    sched::{State, Task},
    terminal::job,
    time::user_hz_ticks,
};

/// The generated files of a process directory.
#[derive(Clone, Copy)]
#[repr(u8)]
pub(super) enum File {
    Cgroup,
    Cmdline,
    Comm,
    Environ,
    GidMap,
    Maps,
    Mountinfo,
    Mounts,
    Mountstats,
    OomScore,
    OomScoreAdj,
    Setgroups,
    Smaps,
    SmapsRollup,
    Stat,
    Statm,
    Status,
    TimensOffsets,
    Timers,
    UidMap,
}

#[derive(Clone, Copy)]
#[repr(u8)]
pub(super) enum Link {
    Cwd,
    Exe,
    Root,
}

/// The entries of `/proc/<pid>`, in name order.
fn names(pid: Pid) -> [(&'static str, Node); 27] {
    [
        ("cgroup", Node::File(ProcFile::Pid(pid, File::Cgroup))),
        ("cmdline", Node::File(ProcFile::Pid(pid, File::Cmdline))),
        ("comm", Node::File(ProcFile::Pid(pid, File::Comm))),
        ("cwd", Node::Link(ProcLink::Pid(pid, Link::Cwd))),
        ("environ", Node::File(ProcFile::Pid(pid, File::Environ))),
        ("exe", Node::Link(ProcLink::Pid(pid, Link::Exe))),
        ("fd", Node::Dir(Dir::Fds(pid))),
        ("fdinfo", Node::Dir(Dir::FdInfos(pid))),
        ("gid_map", Node::File(ProcFile::Pid(pid, File::GidMap))),
        ("maps", Node::File(ProcFile::Pid(pid, File::Maps))),
        ("mountinfo", Node::File(ProcFile::Pid(pid, File::Mountinfo))),
        ("mounts", Node::File(ProcFile::Pid(pid, File::Mounts))),
        (
            "mountstats",
            Node::File(ProcFile::Pid(pid, File::Mountstats)),
        ),
        ("net", Node::Dir(Dir::Net(pid))),
        ("ns", Node::Dir(Dir::Namespaces(pid))),
        ("oom_score", Node::File(ProcFile::Pid(pid, File::OomScore))),
        (
            "oom_score_adj",
            Node::File(ProcFile::Pid(pid, File::OomScoreAdj)),
        ),
        ("root", Node::Link(ProcLink::Pid(pid, Link::Root))),
        ("setgroups", Node::File(ProcFile::Pid(pid, File::Setgroups))),
        ("smaps", Node::File(ProcFile::Pid(pid, File::Smaps))),
        (
            "smaps_rollup",
            Node::File(ProcFile::Pid(pid, File::SmapsRollup)),
        ),
        ("stat", Node::File(ProcFile::Pid(pid, File::Stat))),
        ("statm", Node::File(ProcFile::Pid(pid, File::Statm))),
        ("status", Node::File(ProcFile::Pid(pid, File::Status))),
        (
            "timens_offsets",
            Node::File(ProcFile::Pid(pid, File::TimensOffsets)),
        ),
        ("timers", Node::File(ProcFile::Pid(pid, File::Timers))),
        ("uid_map", Node::File(ProcFile::Pid(pid, File::UidMap))),
    ]
}

pub(super) fn lookup(pid: Pid, name: &[u8]) -> Result<Node> {
    names(pid)
        .into_iter()
        .find(|(entry, _)| entry.as_bytes() == name)
        .map(|(_, node)| node)
        .ok_or(Errno::ENOENT)
}

pub(super) fn entries(pid: Pid) -> impl Iterator<Item = (Vec<u8>, Node)> {
    names(pid)
        .into_iter()
        .map(|(name, node)| (name.as_bytes().to_vec(), node))
}

fn process(pid: Pid) -> Result<Arc<Process>> {
    process::find(pid).ok_or(Errno::ENOENT)
}

/// The process's first living thread, which speaks for it.
fn leader(process: &Process) -> Result<Arc<Task>> {
    process
        .with_threads(|threads| threads.first().cloned())
        .ok_or(Errno::ENOENT)
}

fn with_thread<R>(pid: Pid, f: impl FnOnce(&Process, &Thread) -> Result<R>) -> Result<R> {
    let process = process(pid)?;
    let task = leader(&process)?;
    let thread = task.user().ok_or(Errno::ENOENT)?;
    f(&process, thread)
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
fn inspect<R>(pid: Pid, f: impl FnOnce(&Process, &Thread) -> Result<R>) -> Result<R> {
    with_thread(pid, |process, thread| {
        process.check_inspect()?;
        f(process, thread)
    })
}

/// Whether the caller may open `file` of process `pid`. One that measures
/// the whole system may read every memory map, and who administers a user
/// namespace says whether its members choose their groups.
pub(super) fn check_open(pid: Pid, file: File, access: Access) -> Result<()> {
    match file {
        File::Setgroups if access.contains(Access::WRITE) => process::cred()
            .require_in(&process(pid)?.cred().user_ns, Capability::SysAdmin)
            .map_err(|_| Errno::EACCES),
        File::Environ | File::Maps | File::Smaps | File::SmapsRollup
            if capable(Capability::Perfmon) || capable(Capability::SysAdmin) =>
        {
            Ok(())
        }
        File::Environ | File::Maps | File::Smaps | File::SmapsRollup => {
            process(pid)?.check_inspect()
        }
        _ => Ok(()),
    }
}

fn mm(pid: Pid) -> Result<Arc<Mm>> {
    with_thread(pid, |_, thread| thread.live_mm().ok_or(Errno::ENOENT))
}

pub(super) fn files(pid: Pid) -> Result<Arc<FdTable>> {
    with_thread(pid, |_, thread| thread.live_files().ok_or(Errno::ENOENT))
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
    let task = leader(&process).ok();
    let thread = task.as_ref().and_then(|task| task.user());
    let cred = thread.map_or_else(|| process.cred(), Thread::own_cred);
    let left = match thread.and_then(Thread::live_namespaces) {
        Some(namespaces) => namespaces.link(index, &process, &cred),
        None => namespace::link_of_ended(index, &process, &cred),
    };
    left.ok_or(Errno::ENOENT)
}

/// What the caller sees as the root, to name paths from.
pub(super) fn caller_root() -> vfs::Path {
    current().thread().fs().root()
}

pub(super) fn readlink(pid: Pid, link: Link) -> Result<Vec<u8>> {
    Ok(path_name(&link_target(pid, link)?, &caller_root()))
}

/// The file that `link` of process `pid` stands for.
pub(super) fn link_target(pid: Pid, link: Link) -> Result<vfs::Path> {
    inspect(pid, |_, thread| {
        match link {
            Link::Cwd => thread.live_fs().map(|fs| fs.cwd()),
            Link::Root => thread.live_fs().map(|fs| fs.root()),
            Link::Exe => thread
                .live_mm()
                .and_then(|mm| mm.with(|space| space.image().exe.clone())),
        }
        .ok_or(Errno::ENOENT)
    })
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
        None => pipe::nameless(&file).ok_or(Errno::ENXIO),
    }
}

pub(super) fn fd_target(pid: Pid, fd: i32) -> Result<Vec<u8>> {
    let file = open_file(pid, fd)?;
    Ok(match file.path() {
        Some(path) => path_name(path, &caller_root()),
        None => file.anonymous_name(),
    })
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
    let mut flags = file.flags();
    if files.cloexec(fd) == Ok(true) {
        flags |= OpenFlags::O_CLOEXEC;
    }
    Ok(file.fdinfo(flags.encode(personality)).into_bytes())
}

/// What `file` of process `pid` says, with processes as `view` numbers
/// them.
pub(super) fn read(pid: Pid, file: File, view: &PidNs) -> Result<Vec<u8>> {
    match file {
        File::Cmdline => {
            let mm = mm(pid).ok();
            Ok(mm.map_or_else(Vec::new, |mm| user_bytes(&mm, |image| image.args.clone())))
        }
        File::Environ => {
            check_open(pid, file, Access::READ)?;
            let mm = mm(pid)?;
            Ok(user_bytes(&mm, |image| image.env.clone()))
        }
        File::Cgroup => {
            let mut text = b"0::".to_vec();
            text.extend(cgroup::path_of(&*process(pid)?));
            text.push(b'\n');
            Ok(text)
        }
        File::Comm => {
            let mut comm = process(pid)?.comm();
            comm.push(b'\n');
            Ok(comm)
        }
        File::Maps | File::Smaps | File::SmapsRollup => {
            check_open(pid, file, Access::READ)?;
            let mm = mm(pid)?;
            let text = match file {
                File::Maps => memory::maps(&mm),
                File::Smaps => memory::smaps(&mm),
                _ => memory::smaps_rollup(&mm),
            };
            Ok(text.into_bytes())
        }
        File::Mountinfo => Ok(mounts::info(&*mounts(pid)?, &root(pid)?).into_bytes()),
        File::Mounts => Ok(mounts::table(&*mounts(pid)?, &root(pid)?).into_bytes()),
        File::Mountstats => Ok(mounts::stats(&*mounts(pid)?, &root(pid)?).into_bytes()),
        File::OomScore => {
            let score = cgroup::memory::score(&*process(pid)?);
            Ok(format!("{score}\n").into_bytes())
        }
        File::OomScoreAdj => Ok(format!("{}\n", process(pid)?.oom.get()).into_bytes()),
        File::UidMap => id_map(pid, IdKind::User).map(String::into_bytes),
        File::GidMap => id_map(pid, IdKind::Group).map(String::into_bytes),
        File::Setgroups => {
            let says = match process(pid)?.cred().user_ns.allows_setgroups() {
                true => "allow\n",
                false => "deny\n",
            };
            Ok(says.into())
        }
        File::Stat => stat(pid, view).map(String::into_bytes),
        File::Statm => {
            let sizes = mm(pid).map(|mm| Sizes::of(&mm)).unwrap_or_default();
            Ok(sizes.statm().into_bytes())
        }
        File::Status => status(pid, view).map(String::into_bytes),
        File::TimensOffsets => Ok(time_for_children(pid)?.offsets().into_bytes()),
        File::Timers => Ok(process(pid)?.show_timers().into_bytes()),
    }
}

/// Whether `file` takes writes.
pub(super) fn writable(file: File) -> bool {
    matches!(
        file,
        File::Comm
            | File::OomScoreAdj
            | File::UidMap
            | File::GidMap
            | File::Setgroups
            | File::TimensOffsets
    )
}

/// A map between the ids of the process's user namespace and those of the
/// caller's.
fn id_map(pid: Pid, kind: IdKind) -> Result<String> {
    let ns = process(pid)?.cred().user_ns.clone();
    let mut out = String::new();
    for Extent {
        inside,
        outside,
        count,
    } in ns.shown_map(kind, &process::user_ns())
    {
        let _ = writeln!(out, "{inside:>10} {outside:>10} {count:>10}");
    }
    Ok(out)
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
        File::UidMap => map(IdKind::User),
        File::GidMap => map(IdKind::Group),
        File::Setgroups => {
            let ns = whole(8)?;
            match number::trimmed(data)? {
                "allow" => ns.set_allows_setgroups(true),
                "deny" => ns.set_allows_setgroups(false),
                _ => Err(Errno::EINVAL),
            }
        }
        // Only a process itself says what its first thread is called.
        File::Comm => with_thread(pid, |process, thread| {
            if !core::ptr::eq(process, &**current().process()) {
                return Err(Errno::EINVAL);
            }
            thread.set_comm(data);
            Ok(())
        }),
        File::OomScoreAdj => {
            let value = number::int(number::trimmed(data)?)?;
            process(pid)?
                .oom
                .set(value, capable(Capability::SysResource))
        }
        _ => Err(Errno::EINVAL),
    }
}

/// The bytes of the range `range` picks out of the image, read from the
/// process's memory as it is now.
fn user_bytes(
    mm: &Mm,
    range: impl FnOnce(&crate::mm::user::Image) -> core::ops::Range<u64>,
) -> Vec<u8> {
    mm.with(|space| {
        let range = range(space.image());
        let mut bytes = vec![0u8; (range.end.saturating_sub(range.start)) as usize];
        match space.copy_from_user(VirtAddr::new(range.start), &mut bytes) {
            Ok(()) => bytes,
            Err(_) => Vec::new(),
        }
    })
}

/// The one-letter state `stat` and `status` show: while the process runs,
/// whether its first thread does.
fn state(process: &Process) -> (char, &'static str) {
    let runs = |task: &Task| matches!(task.state(), State::Running | State::Runnable);
    match process.life() {
        Life::Running if leader(process).is_ok_and(|task| runs(&task)) => ('R', "R (running)"),
        Life::Running => ('S', "S (sleeping)"),
        Life::Stopped(_) => ('T', "T (stopped)"),
        Life::Exiting(_) => ('R', "R (running)"),
        Life::Zombie(_) => ('Z', "Z (zombie)"),
    }
}

/// Every process has this much to show, one that has ended too.
fn stat(pid: Pid, view: &PidNs) -> Result<String> {
    let process = &*process(pid)?;
    let mm = mm(pid).ok();
    let group = process.group();
    let (threads, scheduling) = process.with_threads(|threads| {
        let first = threads.first().map(|task| task.scheduling());
        (threads.len().max(1), first.unwrap_or(Scheduling::DEFAULT))
    });
    let (nice, realtime) = (i32::from(scheduling.nice), i32::from(scheduling.priority));
    let comm = String::from_utf8_lossy(&process.comm()).into_owned();
    let sizes = mm.as_deref().map(Sizes::of).unwrap_or_default();
    let resident = sizes.resident();
    // Where a process keeps things is not for everyone to know.
    let (args, env) = match (process.check_inspect(), &mm) {
        (Ok(()), Some(mm)) => {
            mm.with(|space| (space.image().args.clone(), space.image().env.clone()))
        }
        _ => (0..0, 0..0),
    };
    let exit_signal = Signal::SIGCHLD.0;
    let (own, children) = (process.usage(), process.children_usage());
    let (terminal, foreground) = match job::of(process) {
        Some(terminal) => {
            let (dev, foreground) = terminal.dev_and_foreground();
            (dev.encode(), view.shown(foreground))
        }
        None => (0, -1),
    };
    let mut out = format!(
        "{} ({comm}) {} {} {} {} {terminal} {foreground} 4194304 {} {} {} {} {} {} {} {} {} {nice} {threads} 0 0 {} {resident}",
        process.identity().shown(view),
        state(process).0,
        process.ppid(view),
        view.shown(group.pgid),
        view.shown(group.sid),
        own.events.faults.minor,
        children.events.faults.minor,
        own.events.faults.major,
        children.events.faults.major,
        user_hz_ticks(own.time.user),
        user_hz_ticks(own.time.system),
        user_hz_ticks(children.time.user),
        user_hz_ticks(children.time.system),
        match realtime {
            0 => 20 + nice,
            _ => -1 - realtime,
        },
        sizes.mapped * PAGE_SIZE as u64,
    );
    let _ = writeln!(
        out,
        " {} 0 0 0 0 0 0 0 0 0 0 0 0 {exit_signal} 0 {realtime} {} 0 0 0 0 0 0 {} {} {} {} 0",
        u64::MAX,
        scheduling.policy.number(),
        args.start,
        args.end,
        env.start,
        env.end,
    );
    Ok(out)
}

/// Like [`stat`], for a process that has ended too, without what went then.
fn status(pid: Pid, view: &PidNs) -> Result<String> {
    let process = &*process(pid)?;
    let task = leader(process).ok();
    let thread = task.as_ref().and_then(|task| task.user());
    let switches = task
        .as_ref()
        .map(|task| task.switches())
        .unwrap_or_default();
    let cred = thread.map_or_else(|| process.cred(), Thread::own_cred);
    let group = process.group();
    let threads = process.with_threads(|threads| threads.len().max(1));
    let memory = thread
        .and_then(Thread::live_mm)
        .map(|mm| Sizes::of(&mm).status());
    let memory = memory.unwrap_or_default();
    let blocked = thread.map_or(0, |thread| thread.with_signals(|signals| signals.mask));
    let handlers = process.signal_handlers();
    let (mut ignored, mut caught) = (0u64, 0u64);
    for number in 1..=64u32 {
        let action = handlers.action(Signal(number));
        match action.sa_handler {
            crate::process::signal::SIG_DFL => {}
            crate::process::signal::SIG_IGN => ignored |= 1 << (number - 1),
            _ => caught |= 1 << (number - 1),
        }
    }
    let number = process.identity().shown(view);
    let numbers = |pid: Pid| {
        let numbers = process.pid_ns().numbers_from(view, pid).into_iter();
        let numbers: Vec<String> = numbers.map(|number| format!("{number}")).collect();
        numbers.join("\t")
    };
    let names = process::user_ns();
    let uids = [cred.uid, cred.euid, cred.suid, cred.fsuid].map(|id| names.shown_uid(id));
    let gids = [cred.gid, cred.egid, cred.sgid, cred.fsgid].map(|id| names.shown_gid(id));
    let shown = |&gid| format!("{} ", names.shown_gid(gid));
    let groups: String = cred.groups.iter().map(shown).collect();
    let umask = thread.and_then(Thread::live_fs);
    let umask = umask.map(|fs| format!("Umask:\t{:04o}\n", fs.umask()));
    let umask = umask.unwrap_or_default();
    let files = thread.and_then(Thread::live_files);
    let fd_size = files.map_or(0, |files| {
        let last = files.open_files().last().map_or(0, |(fd, _)| fd + 1);
        last.max(64)
    });
    Ok(format!(
        "Name:\t{}\n\
         {umask}\
         State:\t{}\n\
         Tgid:\t{number}\n\
         Ngid:\t0\n\
         Pid:\t{number}\n\
         PPid:\t{}\n\
         TracerPid:\t0\n\
         Uid:\t{}\t{}\t{}\t{}\n\
         Gid:\t{}\t{}\t{}\t{}\n\
         FDSize:\t{fd_size}\n\
         Groups:\t{groups}\n\
         NStgid:\t{}\n\
         NSpid:\t{}\n\
         NSpgid:\t{}\n\
         NSsid:\t{}\n\
         {memory}\
         Threads:\t{threads}\n\
         SigQ:\t0/0\n\
         SigPnd:\t0000000000000000\n\
         ShdPnd:\t0000000000000000\n\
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
         Cpus_allowed:\t1\n\
         Cpus_allowed_list:\t0\n\
         Mems_allowed:\t1\n\
         Mems_allowed_list:\t0\n\
         voluntary_ctxt_switches:\t{}\n\
         nonvoluntary_ctxt_switches:\t{}\n",
        String::from_utf8_lossy(&process.comm()),
        state(process).1,
        process.ppid(view),
        uids[0],
        uids[1],
        uids[2],
        uids[3],
        gids[0],
        gids[1],
        gids[2],
        gids[3],
        numbers(pid),
        numbers(pid),
        numbers(group.pgid),
        numbers(group.sid),
        cred.inheritable.bits(),
        cred.permitted.bits(),
        cred.effective.bits(),
        cred.bounding.bits(),
        cred.ambient.bits(),
        u8::from(thread.is_some_and(Thread::no_new_privs)),
        thread.map_or(0, |thread| thread.seccomp_mode() as u8),
        thread.map_or(0, Thread::seccomp_filter_count),
        switches.voluntary,
        switches.involuntary,
    ))
}
