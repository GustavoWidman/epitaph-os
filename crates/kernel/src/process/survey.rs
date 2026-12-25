//! What keeps programs from going on under the next kernel. The record of
//! them that the next one takes holds a process with one thread, alone on a
//! serial line and an initramfs. Whatever else there is stands in the way,
//! and each thing gets a line here.
//!
//! The patterns here name every field and have no `..`. A new field does not
//! compile until it stands with those that the record has, with those that
//! get a line, or with those that the next kernel makes anew.

use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::{fmt::Display, iter};

use ::cgroup::ROOT;
use abi::Errno;
use vfs::{FdTable, OpenFile, Path};

use super::{seccomp::Mode, Controls, Life, Mm, Pid, Process, Thread};
use crate::{
    block, fs,
    mm::user::{Backing, Sharing, Vma, VmaName},
    namespace::{Namespaces, Net, LINKS},
    netdev::config,
    sched::reschedule_if_needed,
    syscall::bpf,
    terminal::{job, TerminalFile},
};

const FIRST: Pid = 1;

/// One line for each thing, and nothing if there is none.
pub fn report() -> Result<String, Errno> {
    let mut all = String::new();
    let mut last = 0;
    while let Some(process) = super::next_after(last).map_err(|_| Errno::EAGAIN)? {
        last = process.pid();
        let mut lines = Lines {
            all: &mut all,
            about: format!("{last} {}", shown(&process.comm())),
        };
        match last {
            FIRST => look_at(&process, &mut lines),
            _ => lines.add("it is not the first process"),
        }
        reschedule_if_needed();
    }
    let mut lines = Lines {
        all: &mut all,
        about: String::from("files"),
    };
    fs::ext4::rest::in_the_way()
        .iter()
        .for_each(|why| lines.add(why));
    lines.about = String::from("disks");
    block::made_disks()
        .iter()
        .for_each(|name| lines.add(format_args!("{name} is made of a file or of other disks")));
    Ok(all)
}

struct Lines<'a> {
    all: &'a mut String,
    about: String,
}

impl Lines<'_> {
    fn add(&mut self, what: impl Display) {
        *self.all += &format!("{}: {what}\n", self.about);
    }

    fn add_if(&mut self, is_there: bool, what: &str) {
        if is_there {
            self.add(what);
        }
    }
}

/// A name that a program chose, on one line.
fn shown(name: &[u8]) -> String {
    format!("{}", String::from_utf8_lossy(name).escape_debug())
}

fn look_at(process: &Arc<Process>, lines: &mut Lines<'_>) {
    let Process {
        // The record has these.
        pid: _,
        started: _,
        group: _,
        family: _,
        personality: _,
        rlimits: _,
        signal_handlers: _,
        pending: _,
        controls,
        execs: _,
        oom: _,
        alarm: _,
        account: _,
        controlling: _,
        // These get a line.
        is_native: _,
        timers: _,
        membership,
        state: _,
        threads,
        // Of the first process they are always the same.
        autoreap: _,
        spared: _,
        own_ppid: _,
        mother: _,
        // What follows from the above.
        identity: _,
        holds_numbers: _,
        cred: _,
        counted: _,
        serial: _,
        // For the time after the end, and for those that wait for something.
        last_comm: _,
        last_guard: _,
        last_login: _,
        continues: _,
        child_events: _,
        child_head: _,
        resumed: _,
        thread_exited: _,
        signal_head: _,
        tellers: _,
        reaped: _,
        ended: _,
        // They work for rings, which get a line.
        helpers: _,
        workers: _,
        pollers: _,
    } = &**process;
    let Controls {
        // The record has these.
        death_signal: _,
        subreaper: _,
        exception: _,
        // For the time after the end.
        dumped: _,
    } = controls;
    lines.add_if(process.life() != Life::Running, "it is stopped or ends");
    lines.add_if(process.is_native(), "it makes calls of Epitaph's own");
    lines.add_if(process.has_timers(), "it has timers of timer_create");
    lines.add_if(membership.group() != ROOT, "it is in a control group");
    let is_elsewhere = job::of(process).is_some_and(|terminal| !terminal.is_on_line());
    lines.add_if(is_elsewhere, "its terminal is not a serial line");
    let (count, first) = {
        let threads = threads.lock();
        (threads.len(), threads.first().cloned())
    };
    lines.add_if(count > 1, "it has more than one thread");
    if let Some(thread) = first.as_ref().and_then(|task| task.user()) {
        look_at_thread(thread, lines);
        look_at_places(process, thread, lines);
        look_at_files(thread, lines);
        look_at_memory(thread, lines);
    }
}

fn look_at_thread(thread: &Thread, lines: &mut Lines<'_>) {
    let Thread {
        // The record has these.
        started: _,
        tid: _,
        process: _,
        cred: _,
        login: _,
        no_new_privs: _,
        over_nproc: _,
        signals: _,
        clear_child_tid: _,
        robust_list: _,
        rseq: _,
        persona: _,
        io_context: _,
        policy: _,
        timer_slack: _,
        faults: _,
        io: _,
        comm: _,
        context: _,
        // These get a line, or what is in them does.
        keyrings,
        seccomp: _,
        trace,
        resources: _,
        rings,
        translation: _,
        store_bypass,
        branches,
        // What follows from the above.
        call_work: _,
        counted: _,
        cpu_next: _,
        shown_time: _,
        places: _,
        parked: _,
        // What the thread is about to do or waits for. The one that asks for
        // the next kernel is in that call and has nothing of these.
        notify: _,
        owes_memory: _,
        lacks_room: _,
        exit_requested: _,
        resting: _,
        work: _,
        is_leaving: _,
        restart: _,
        may_restart: _,
        makes_again: _,
        resume: _,
        stake: _,
        vfork: _,
        end: _,
    } = thread;
    lines.add_if(trace.is_attached(), "it is traced");
    lines.add_if(
        thread.seccomp_mode() != Mode::Disabled,
        "seccomp filters its calls",
    );
    lines.add_if(thread.cred().domain.is_some(), "Landlock confines it");
    let has_keys = !keyrings.lock().is_empty();
    lines.add_if(has_keys, "it has keyrings");
    lines.add_if(!rings.is_empty(), "it uses io_uring");
    lines.add_if(thread.is_translated(), "it is of another architecture");
    lines.add_if(
        !store_bypass.is_default() || !branches.is_default(),
        "it chose how its CPU speculates",
    );
}

/// Where the process is and what it sees the system through.
fn look_at_places(process: &Process, thread: &Thread, lines: &mut Lines<'_>) {
    let Some(namespaces) = thread.live_namespaces() else {
        return;
    };
    let cred = thread.cred();
    for (index, name) in LINKS.iter().enumerate() {
        let is_first = namespaces.link(index, process, &cred).is_initial();
        lines.add_if(!is_first, &format!("its {name} namespace is a new one"));
    }
    let top = namespaces.mounts.root();
    if let Some(fs) = thread.live_fs() {
        // The record has the third, the umask.
        let (root, working, _) = fs.all();
        for (what, path) in [("root", root), ("working", working)] {
            if !path.same(&top) {
                let name = shown(&path.name_from(&top));
                lines.add(format_args!("its {what} directory is {name}"));
            }
        }
    }
    look_at_mounts(&namespaces, &top, lines);
    look_at_ipc(&namespaces, lines);
    look_at_network(lines);
    lines.add_if(bpf::has_programs(), "there are BPF programs");
}

/// The next kernel mounts its initramfs and devtmpfs, and nothing else.
fn look_at_mounts(namespaces: &Namespaces, top: &Path, lines: &mut Lines<'_>) {
    lines.add_if(!fs::is_initramfs(top), "the root is no initramfs");
    let mut others = Vec::new();
    let mut has_devices = false;
    namespaces.mounts.visit_roots(|path| {
        if path.same(top) {
            return;
        }
        let name = path.name_from(top);
        if name == b"/dev" && path.filesystem_name() == "devtmpfs" && !has_devices {
            has_devices = true;
            return;
        }
        // The empty one that every kernel has its root on.
        if name == b"/" && path.filesystem_name() == "nullfs" {
            return;
        }
        others.push(name);
    });
    for name in others {
        lines.add(format_args!("{} is mounted", shown(&name)));
    }
}

/// The next kernel starts with a network that nobody set up. Others than the
/// first there are none, as a process or a file would have them.
fn look_at_network(lines: &mut Lines<'_>) {
    config::start::changes()
        .iter()
        .for_each(|line| lines.add(line));
    let filter = &Net::INITIAL.netfilter;
    let has_rules = !filter.ruleset().is_empty();
    lines.add_if(has_rules, "there are rules of a packet filter");
    let has_sets = !filter.ipsets.is_empty();
    lines.add_if(has_sets, "there are sets of a packet filter");
}

fn look_at_ipc(namespaces: &Namespaces, lines: &mut Lines<'_>) {
    let ipc = &namespaces.ipc;
    lines.add_if(
        !ipc.shm.list(0, 1).is_empty(),
        "there is shared memory of shmget",
    );
    lines.add_if(
        !ipc.sem.list(0, 1).is_empty(),
        "there are semaphores of semget",
    );
    lines.add_if(
        !ipc.msg.list(0, 1).is_empty(),
        "there are message queues of msgget",
    );
    lines.add_if(
        !ipc.mqueue.is_empty(),
        "there are message queues of mq_open",
    );
}

fn look_at_files(thread: &Thread, lines: &mut Lines<'_>) {
    let Some(files) = thread.live_files() else {
        return;
    };
    for (number, file) in open_files(&files) {
        if let Some(why) = why_no_file(&file) {
            lines.add(format_args!("descriptor {number} {why}"));
        }
    }
}

/// The descriptors in `files` that are open, and what they are open for.
pub(super) fn open_files(files: &FdTable) -> impl Iterator<Item = (i32, Arc<OpenFile>)> + '_ {
    let mut next = 0;
    let numbers = iter::from_fn(move || {
        let number = files.next_open(next)?;
        next = number as usize + 1;
        Some(number)
    });
    // Another thread may close one meanwhile.
    numbers.filter_map(|number| Some((number, files.get(number).ok()?)))
}

/// What the record has no place for in an open file.
fn why_no_file(file: &OpenFile) -> Option<&'static str> {
    let Some(on_terminal) = file.ops_as::<TerminalFile>() else {
        return Some("is not on a serial line");
    };
    if !on_terminal.terminal().is_on_line() {
        return Some("is not on a serial line");
    }
    if on_terminal.hung_up() {
        return Some("is of a terminal that hung up");
    }
    (file.has_attachments()).then_some("has a lock, or somebody to signal")
}

fn look_at_memory(thread: &Thread, lines: &mut Lines<'_>) {
    let Some(mm) = thread.live_mm() else {
        return;
    };
    let Mm {
        // The record has these.
        core: _,
        barriers: _,
        // These get a line, or what is in them does.
        space: _,
        aio,
        // That of the thread, which gets a line if it is a new one.
        owner: _,
        // What follows from the above.
        root: _,
        serial: _,
        has_grown: _,
        threads: _,
    } = &*mm;
    let (mappings, swapped) = mm.with(|space| {
        let odd = space.vmas().filter_map(|vma| {
            let why = why_not(vma)?;
            Some((vma.start.as_u64(), vma.end.as_u64(), why))
        });
        (odd.collect::<Vec<_>>(), space.swapped())
    });
    for (start, end, why) in mappings {
        lines.add(format_args!("{start:x}-{end:x} {why}"));
    }
    lines.add_if(swapped != 0, "it has pages in swap");
    lines.add_if(!aio.is_empty(), "it uses io_setup");
}

/// What the record has no place for in a mapping.
fn why_not(vma: &Vma) -> Option<&'static str> {
    let Vma {
        // The record has these.
        start: _,
        end: _,
        protection: _,
        traits: _,
        name,
        // These get a line.
        sharing,
        backing,
    } = vma;
    // The kernel's own pages go along.
    if matches!(name, VmaName::Vdso | VmaName::Vvar) {
        return None;
    }
    if *sharing == Sharing::Shared {
        return Some("is mapped as shared");
    }
    match backing {
        Backing::Anonymous => None,
        Backing::Object { object, .. } if object.kept().is_some() => None,
        Backing::Object { object, .. } => match object.file() {
            Some(file) if fs::is_initramfs(file) => None,
            _ => Some("maps what is no file of the initramfs"),
        },
    }
}
