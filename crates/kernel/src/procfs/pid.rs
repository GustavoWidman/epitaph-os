//! `/proc/<pid>`: one directory per process.

use alloc::{format, string::String, sync::Arc, vec, vec::Vec};
use core::{fmt::Write, sync::atomic::Ordering};

use abi::{Errno, OpenFlags, Signal};
use cred::Capability;
use vfs::{FdTable, OpenFile, Result};

use super::{mounts, Dir, File as ProcFile, Link as ProcLink, Node};
use crate::{
    cgroup,
    mm::{
        user::{Backing, Protection, Sharing, VmaName},
        VirtAddr, PAGE_SIZE,
    },
    pipe,
    process::{self, capable, current, Life, Mm, Pid, Process, Thread},
    sched::Task,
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
    Maps,
    Mountinfo,
    Mounts,
    OomScoreAdj,
    Stat,
    Statm,
    Status,
}

#[derive(Clone, Copy)]
#[repr(u8)]
pub(super) enum Link {
    Cwd,
    Exe,
    Root,
}

/// The entries of `/proc/<pid>`, in name order.
fn names(pid: Pid) -> [(&'static str, Node); 16] {
    [
        ("cgroup", Node::File(ProcFile::Pid(pid, File::Cgroup))),
        ("cmdline", Node::File(ProcFile::Pid(pid, File::Cmdline))),
        ("comm", Node::File(ProcFile::Pid(pid, File::Comm))),
        ("cwd", Node::Link(ProcLink::Pid(pid, Link::Cwd))),
        ("environ", Node::File(ProcFile::Pid(pid, File::Environ))),
        ("exe", Node::Link(ProcLink::Pid(pid, Link::Exe))),
        ("fd", Node::Dir(Dir::Fds(pid))),
        ("fdinfo", Node::Dir(Dir::FdInfos(pid))),
        ("maps", Node::File(ProcFile::Pid(pid, File::Maps))),
        ("mountinfo", Node::File(ProcFile::Pid(pid, File::Mountinfo))),
        ("mounts", Node::File(ProcFile::Pid(pid, File::Mounts))),
        (
            "oom_score_adj",
            Node::File(ProcFile::Pid(pid, File::OomScoreAdj)),
        ),
        ("root", Node::Link(ProcLink::Pid(pid, Link::Root))),
        ("stat", Node::File(ProcFile::Pid(pid, File::Stat))),
        ("statm", Node::File(ProcFile::Pid(pid, File::Statm))),
        ("status", Node::File(ProcFile::Pid(pid, File::Status))),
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
/// the whole system may read every memory map.
pub(super) fn check_open(pid: Pid, file: File) -> Result<()> {
    match file {
        File::Environ | File::Maps
            if capable(Capability::Perfmon) || capable(Capability::SysAdmin) =>
        {
            Ok(())
        }
        File::Environ | File::Maps => process(pid)?.check_inspect(),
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

/// What the caller sees as the root, to name paths from.
fn caller_root() -> vfs::Path {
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

fn path_name(path: &vfs::Path, root: &vfs::Path) -> Vec<u8> {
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

/// The file open as `fd` in process `pid`, for who opens it again. `None`
/// for one that has no path and cannot be opened again either.
pub(super) fn fd_file(pid: Pid, fd: i32) -> Result<Option<vfs::Path>> {
    let file = open_file(pid, fd)?;
    Ok(match file.path() {
        Some(path) => Some(path.clone()),
        None => pipe::nameless(&file),
    })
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

pub(super) fn read(pid: Pid, file: File) -> Result<Vec<u8>> {
    match file {
        File::Cmdline => {
            let mm = mm(pid)?;
            Ok(user_bytes(&mm, |image| image.args.clone()))
        }
        File::Environ => {
            check_open(pid, file)?;
            let mm = mm(pid)?;
            Ok(user_bytes(&mm, |image| image.env.clone()))
        }
        File::Cgroup => {
            let mut text = b"0::".to_vec();
            text.extend(cgroup::path_of(&*process(pid)?));
            text.push(b'\n');
            Ok(text)
        }
        File::Comm => with_thread(pid, |_, thread| {
            let mut comm = thread.comm();
            comm.push(b'\n');
            Ok(comm)
        }),
        File::Maps => check_open(pid, file)
            .and_then(|()| maps(pid))
            .map(String::into_bytes),
        File::Mountinfo => Ok(mounts::info(&root(pid)?).into_bytes()),
        File::Mounts => Ok(mounts::table(&root(pid)?).into_bytes()),
        File::OomScoreAdj => {
            let process = process(pid)?;
            let adj = process.controls.oom_score_adj.load(Ordering::Relaxed);
            Ok(format!("{adj}\n").into_bytes())
        }
        File::Stat => stat(pid).map(String::into_bytes),
        File::Statm => {
            let (size, resident) = memory_pages(&*mm(pid)?);
            Ok(format!("{size} {resident} 0 0 0 0 0\n").into_bytes())
        }
        File::Status => status(pid).map(String::into_bytes),
    }
}

/// Whether `file` takes writes.
pub(super) fn writable(file: File) -> bool {
    matches!(file, File::OomScoreAdj)
}

pub(super) fn write(pid: Pid, file: File, text: &[u8]) -> Result<()> {
    if !writable(file) {
        return Err(Errno::EINVAL);
    }
    let adj = core::str::from_utf8(text)
        .ok()
        .and_then(|text| text.trim().parse::<i32>().ok())
        .filter(|adj| (-1000..=1000).contains(adj))
        .ok_or(Errno::EINVAL)?;
    let process = process(pid)?;
    let controls = &process.controls;
    let privileged = capable(Capability::SysResource);
    if !privileged && adj < controls.oom_score_adj_min.load(Ordering::Relaxed) {
        return Err(Errno::EACCES);
    }
    controls.oom_score_adj.store(adj, Ordering::Relaxed);
    if privileged {
        controls.oom_score_adj_min.store(adj, Ordering::Relaxed);
    }
    Ok(())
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

/// The pages mapped and the pages present.
fn memory_pages(mm: &Mm) -> (u64, u64) {
    mm.with(|space| {
        let mut size = 0;
        let mut resident = 0;
        for vma in space.vmas() {
            size += (vma.end.as_u64() - vma.start.as_u64()) / PAGE_SIZE as u64;
            crate::mm::paging::leaves(space.root().table(), vma.start, vma.end, |_| resident += 1);
        }
        (size, resident)
    })
}

fn maps(pid: Pid) -> Result<String> {
    let root = caller_root();
    let mm = mm(pid)?;
    let mut out = String::new();
    mm.with(|space| {
        for vma in space.vmas() {
            let protection = vma.protection;
            let flag = |right: Protection, letter: char| {
                if protection.contains(right) && protection != Protection::NONE {
                    letter
                } else {
                    '-'
                }
            };
            let (offset, dev, ino, file_name) = match &vma.backing {
                Backing::Object { object, first_page } => match object.file() {
                    Some(file) => {
                        let stat = file.stat();
                        let dev = vfs::Dev::decode(stat.dev);
                        (
                            first_page * PAGE_SIZE as u64,
                            dev,
                            stat.ino,
                            Some(path_name(file, &root)),
                        )
                    }
                    None => (0, vfs::Dev::default(), 0, None),
                },
                Backing::Anonymous => (0, vfs::Dev::default(), 0, None),
            };
            let name = match (&vma.name, file_name) {
                (_, Some(name)) => name,
                (VmaName::Path(name), None) => name.to_vec(),
                (VmaName::Heap, None) => b"[heap]".to_vec(),
                (VmaName::Stack, None) => b"[stack]".to_vec(),
                (VmaName::Vdso, None) => b"[vdso]".to_vec(),
                (VmaName::Vvar, None) => b"[vvar]".to_vec(),
                (VmaName::Anonymous, None) => Vec::new(),
            };
            let line = format!(
                "{:08x}-{:08x} {}{}{}{} {offset:08x} {:02x}:{:02x} {ino}",
                vma.start.as_u64(),
                vma.end.as_u64(),
                flag(Protection::READ, 'r'),
                flag(Protection::WRITE, 'w'),
                flag(Protection::EXEC, 'x'),
                if vma.sharing == Sharing::Shared {
                    's'
                } else {
                    'p'
                },
                dev.major,
                dev.minor,
            );
            out.push_str(&line);
            if !name.is_empty() {
                for _ in line.len()..73 {
                    out.push(' ');
                }
                out.push_str(&String::from_utf8_lossy(&name));
            }
            out.push('\n');
        }
    });
    Ok(out)
}

/// The one-letter state `stat` and `status` show.
fn state(process: &Process) -> (char, &'static str) {
    match process.life() {
        Life::Running => ('S', "S (sleeping)"),
        Life::Stopped(_) => ('T', "T (stopped)"),
        Life::Exiting(_) => ('R', "R (running)"),
        Life::Zombie(_) => ('Z', "Z (zombie)"),
    }
}

fn stat(pid: Pid) -> Result<String> {
    with_thread(pid, |process, thread| {
        let group = process.group();
        let (threads, nice) = process.with_threads(|threads| {
            let nice = threads.first().map_or(0, |task| task.nice());
            (threads.len(), nice)
        });
        let comm = String::from_utf8_lossy(&thread.comm()).into_owned();
        let mm = thread.live_mm().ok_or(Errno::ENOENT)?;
        let (size, resident) = memory_pages(&mm);
        // Where a process keeps things is not for everyone to know.
        let (args, env) = match process.check_inspect() {
            Ok(()) => mm.with(|space| (space.image().args.clone(), space.image().env.clone())),
            Err(_) => (0..0, 0..0),
        };
        let exit_signal = Signal::SIGCHLD.0;
        let (own, children) = (process.cpu_time(), process.children_cpu_time());
        let (terminal, foreground) = match job::of(process) {
            Some(terminal) => {
                let (dev, foreground) = terminal.dev_and_foreground();
                (dev.encode(), foreground)
            }
            None => (0, -1),
        };
        let mut out = format!(
            "{pid} ({comm}) {} {} {} {} {terminal} {foreground} 4194304 0 0 0 0 {} {} {} {} {} {nice} {threads} 0 0 {} {resident}",
            state(process).0,
            process.ppid(),
            group.pgid,
            group.sid,
            user_hz_ticks(own.user),
            user_hz_ticks(own.system),
            user_hz_ticks(children.user),
            user_hz_ticks(children.system),
            20 + nice,
            size * PAGE_SIZE as u64,
        );
        let _ = writeln!(
            out,
            " {} 0 0 0 0 0 0 0 0 0 0 0 0 {exit_signal} 0 0 0 0 0 0 0 0 0 {} {} {} {} 0",
            u64::MAX,
            args.start,
            args.end,
            env.start,
            env.end,
        );
        Ok(out)
    })
}

fn status(pid: Pid) -> Result<String> {
    with_thread(pid, |process, thread| {
        let cred = thread.cred();
        let group = process.group();
        let threads = process.with_threads(|threads| threads.len());
        let mm = thread.live_mm().ok_or(Errno::ENOENT)?;
        let (size, resident) = memory_pages(&mm);
        let kib = |pages: u64| pages * PAGE_SIZE as u64 / 1024;
        let blocked = thread.with_signals(|signals| signals.mask);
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
        let groups: String = cred.groups.iter().map(|gid| format!("{gid} ")).collect();
        let umask = thread.live_fs().ok_or(Errno::ENOENT)?.umask();
        let fd_size = thread
            .live_files()
            .ok_or(Errno::ENOENT)?
            .open_files()
            .last()
            .map_or(0, |(fd, _)| fd + 1)
            .max(64);
        Ok(format!(
            "Name:\t{}\n\
             Umask:\t{umask:04o}\n\
             State:\t{}\n\
             Tgid:\t{pid}\n\
             Ngid:\t0\n\
             Pid:\t{pid}\n\
             PPid:\t{}\n\
             TracerPid:\t0\n\
             Uid:\t{}\t{}\t{}\t{}\n\
             Gid:\t{}\t{}\t{}\t{}\n\
             FDSize:\t{fd_size}\n\
             Groups:\t{groups}\n\
             NStgid:\t{pid}\n\
             NSpid:\t{pid}\n\
             NSpgid:\t{}\n\
             NSsid:\t{}\n\
             VmPeak:\t{:8} kB\n\
             VmSize:\t{:8} kB\n\
             VmRSS:\t{:8} kB\n\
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
             voluntary_ctxt_switches:\t0\n\
             nonvoluntary_ctxt_switches:\t0\n",
            String::from_utf8_lossy(&thread.comm()),
            state(process).1,
            process.ppid(),
            cred.uid,
            cred.euid,
            cred.suid,
            cred.fsuid,
            cred.gid,
            cred.egid,
            cred.sgid,
            cred.fsgid,
            group.pgid,
            group.sid,
            kib(size),
            kib(size),
            kib(resident),
            cred.inheritable.bits(),
            cred.permitted.bits(),
            cred.effective.bits(),
            cred.bounding.bits(),
            cred.ambient.bits(),
            u8::from(thread.no_new_privs()),
            thread.seccomp_mode() as u8,
            thread.seccomp_filter_count(),
        ))
    })
}
