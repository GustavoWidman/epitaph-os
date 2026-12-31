//! What keeps programs from going on under the next kernel. The record of
//! them that the next one takes holds processes with their threads and their
//! memory, the mounts with the places that they have files at, and the serial
//! lines, pipes and the like that they have open. Whatever else there is stands
//! in the way, and each thing gets a line here.
//!
//! The patterns here name every field and have no `..`. A new field does not
//! compile until it stands with those that the record has, with those that
//! get a line, or with those that the next kernel makes anew.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    format,
    string::String,
    sync::Arc,
    vec::Vec,
};
use core::{
    fmt::{self, Display, Formatter},
    iter, mem,
};

use abi::Errno;
use handover::parts::{Requests, Space};
use landlock::{Domain, Ruleset};
use vfs::{FdTable, MountNs, OpenFile, Path};

use super::{leave::files, translator, Controls, Life, Mm, Pid, Process, Thread};
use crate::{
    aio::{record::TOO_MANY, Contexts},
    block::{self, BlockFile},
    dev,
    epoll::Epoll,
    eventfd::EventFd,
    fs::{
        self, fuse, nfs,
        nsfs::{self, NsFile},
        written,
    },
    inet::{
        icmp::RawSocket,
        netfilter,
        tcp::{self, TcpSocket},
        udp::UdpSocket,
    },
    inotify::Inotify,
    ipc::{self, mqueue::Queue},
    kexec::memory::gather,
    mm::{
        swap,
        user::{Backing, Sharing, Vma, VmaName},
    },
    namespace::{self, Namespace, Namespaces, Net},
    native::queue as native,
    netdev::{config, netlink::NetlinkSocket, packet::PacketSocket, tun::TunFile},
    pidfd::PidFd,
    pipe,
    sched::reschedule_if_needed,
    signalfd::SignalFd,
    syscall::bpf,
    terminal::{pty::MasterFile, vt::record as consoles, TerminalFile},
    timerfd::TimerFd,
    unix::{self, record::Reached},
    uring,
};

/// What processes and threads have themselves and what else may keep them from
/// coming to rest, a line for each thing. Programs may run meanwhile, and
/// whatever they close or leave is gone at once: this holds no file, memory,
/// path or namespace of theirs. [`report`] has all of these lines too.
///
/// It also looks at the packet filter, which takes as long as loading that did.
/// [`filter`] finds that done, unless somebody changes a rule meanwhile.
pub fn before_rest() -> Result<String, Errno> {
    let mut all = String::new();
    let mut last = 0;
    let mut has_machine = false;
    let mut found = Vec::new();
    while let Some(process) = super::next_after(last).map_err(|_| Errno::EAGAIN)? {
        last = process.pid();
        let mut lines = Lines {
            all: &mut all,
            about: About::Thread(&process, last),
        };
        keeps_process(&process).for_each(|what| lines.add(what));
        if !mem::replace(&mut has_machine, true) {
            look_at_filter(&mut lines);
        }
        gather(&mut found, |take| {
            process.with_threads(|threads| {
                for thread in threads.iter().filter_map(|task| task.user()) {
                    keeps_thread(thread).for_each(|what| take(&(thread.tid(), what)));
                }
            });
        })?;
        for &(tid, what) in &found {
            lines.about = About::Thread(&process, tid);
            lines.add(what);
        }
        reschedule_if_needed();
    }
    look_at_servers(&mut Lines {
        all: &mut all,
        about: About::Part("files"),
    });
    look_at_disks(&mut Lines {
        all: &mut all,
        about: About::Part("disks"),
    })?;
    look_at_guests(&mut Lines {
        all: &mut all,
        about: About::Part("virtual machines"),
    });
    Ok(all)
}

/// The next kernel would have to know all that a CPU keeps of a guest.
fn look_at_guests(lines: &mut Lines<'_>) {
    #[cfg(all(feature = "kvm", target_arch = "x86_64"))]
    if let count @ 1.. = crate::kvm::count() {
        lines.add(format_args!(
            "there are {count}, which end with this kernel"
        ));
    }
    #[cfg(not(all(feature = "kvm", target_arch = "x86_64")))]
    let _ = lines;
}

/// The disks that programs made of files, of others and of memory.
fn look_at_disks(lines: &mut Lines<'_>) -> Result<(), Errno> {
    let loops = block::loop_device::record::in_the_way()?;
    let mapped = block::mapper::record::in_the_way()?;
    let all = loops.iter().chain(&mapped);
    all.for_each(|line| lines.add(line));
    Ok(())
}

/// A server may be a program that rests before those that wait for it.
fn look_at_servers(lines: &mut Lines<'_>) {
    fuse::gate::in_the_way()
        .iter()
        .for_each(|why| lines.add(why));
    nfs::in_the_way().iter().for_each(|why| lines.add(why));
}

/// One line for each thing, and nothing if there is none. What no process has
/// for itself gets its line with the first one. While programs run, what they
/// close may stay open until this has looked at it.
pub fn report() -> Result<String, Errno> {
    look(true)
}

/// All lines of [`report`] but those of [`filter`].
pub fn report_without_filter() -> Result<String, Errno> {
    look(false)
}

/// What keeps the packet filter from going on, as a part of [`report`]. The look
/// makes a filter, which goes deep in the stack. So the way to the next kernel
/// asks for this alone, with nothing of [`report`] on the stack, and this is never
/// inlined.
#[inline(never)]
pub fn filter() -> Result<String, Errno> {
    let mut all = String::new();
    if let Some(process) = super::next_after(0).map_err(|_| Errno::EAGAIN)? {
        look_at_filter(&mut Lines {
            all: &mut all,
            about: About::Thread(&process, process.pid()),
        });
    }
    Ok(all)
}

fn look(at_filter: bool) -> Result<String, Errno> {
    let mut all = String::new();
    let mut last = 0;
    let mut has_machine = false;
    let mut seen = Seen::default();
    while let Some(process) = super::next_after(last).map_err(|_| Errno::EAGAIN)? {
        last = process.pid();
        let mut lines = Lines {
            all: &mut all,
            about: About::Thread(&process, last),
        };
        look_at(&process, &mut lines);
        look_at_domain(process.cred().domain.as_ref(), &mut seen, &mut lines);
        let threads = process.tasks()?;
        seen.files = None;
        seen.memory = None;
        for thread in threads.iter().filter_map(|task| task.user()) {
            lines.about = About::Thread(&process, thread.tid());
            look_at_thread(thread, &mut lines);
            look_at_domain(thread.cred().domain.as_ref(), &mut seen, &mut lines);
            look_at_files(thread, &mut seen, &mut lines);
            look_at_memory(thread, &mut seen, &mut lines)?;
            if let Some(namespaces) = thread.live_namespaces() {
                look_at_places(thread, &namespaces, &mut lines);
                look_at_mounts(&namespaces.mounts, &mut seen, &mut lines);
                look_at_ipc(&namespaces.ipc, &mut seen, &mut lines);
                if !mem::replace(&mut has_machine, true) {
                    look_at_machine(&namespaces, at_filter, &mut seen, &mut lines);
                }
            }
            reschedule_if_needed();
        }
        reschedule_if_needed();
    }
    let mut lines = Lines {
        all: &mut all,
        about: About::Part("files"),
    };
    look_at_servers(&mut lines);
    fs::rest::in_the_way().iter().for_each(|why| lines.add(why));
    lines.about = About::Part("virtual consoles");
    consoles::in_graphics_mode()
        .for_each(|number| lines.add(format_args!("tty{number} is in graphics mode")));
    lines.about = About::Part("disks");
    look_at_disks(&mut lines)?;
    lines.about = About::Part("virtual machines");
    look_at_guests(&mut lines);
    lines.about = About::Part("disks");
    swap::for_each_area_in_place(|area| {
        if let Some(why) = swap::record::in_the_way(area) {
            let name = area.path.name_from(&fs::vfs().root());
            let name = String::from_utf8_lossy(&name).into_owned();
            lines.add(format_args!(
                "{} is a swap area that {why}",
                name.escape_debug()
            ));
        }
    });
    Ok(all)
}

/// What a thread of the process had that another one shares with it, and what
/// sockets of any process led to.
#[derive(Default)]
struct Seen {
    /// None of it stays open for that.
    reached: unix::record::Seen,
    files: Option<Arc<FdTable>>,
    memory: Option<Arc<Mm>>,
    /// The serial numbers of mount namespaces.
    trees: BTreeSet<u64>,
    /// Mount namespaces whose files a mount shows, to look at after this one.
    shown: Vec<Arc<MountNs>>,
    is_looking: bool,
    /// The numbers of IPC namespaces.
    ipcs: BTreeSet<u64>,
    /// The layers of Landlock domains, by their addresses, which stay theirs.
    layers: BTreeMap<usize, Arc<Ruleset>>,
}

/// Whether `last` is another one than `this`, which takes its place.
fn is_new<T>(last: &mut Option<Arc<T>>, this: &Arc<T>) -> bool {
    let old = last.replace(this.clone());
    !old.is_some_and(|old| Arc::ptr_eq(&old, this))
}

struct Lines<'a> {
    all: &'a mut String,
    about: About<'a>,
}

/// What a line is about. Most have nothing to say, so the name is only looked
/// up for a line.
enum About<'a> {
    /// The thread of a process with this number.
    Thread(&'a Process, Pid),
    /// A part of the machine.
    Part(&'static str),
}

impl Display for About<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let (process, tid) = match self {
            Self::Thread(process, tid) => (process, *tid),
            Self::Part(name) => return f.write_str(name),
        };
        let pid = process.pid();
        write!(f, "{pid} {}", shown(&process.comm()))?;
        match tid == pid {
            true => Ok(()),
            false => write!(f, ", thread {tid}"),
        }
    }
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
        autoreap: _,
        mother: _,
        started: _,
        group: _,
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
        membership: _,
        last_comm: _,
        last_guard: _,
        last_login: _,
        // These get a line, or what is in them does.
        family: _,
        is_native: _,
        timers: _,
        state: _,
        threads: _,
        // Those of the first process are always the same, and so are those of
        // others.
        spared: _,
        own_ppid: _,
        // What follows from the above.
        identity: _,
        holds_numbers: _,
        comes_to_gate: _,
        cred: _,
        counted: _,
        serial: _,
        // For those that wait for something.
        continues: _,
        child_events: _,
        child_head: _,
        resumed: _,
        thread_exited: _,
        signal_head: _,
        tellers: _,
        reaped: _,
        ended: _,
        // They work for rings, whose requests get a line.
        helpers: _,
        workers,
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
    keeps_process(process).for_each(|what| lines.add(what));
    lines.add_if(
        process.times_the_gone(),
        "it has a timer on the CPU time of something that is gone",
    );
    let has_chosen = workers.get().is_some_and(|workers| workers.are_chosen());
    lines.add_if(has_chosen, "it chose the workers of its io_uring");
}

/// What `process` has itself that may keep it from coming to rest.
fn keeps_process(process: &Arc<Process>) -> impl Iterator<Item = &'static str> {
    let is_traced = {
        let state = process.state.lock();
        // That of a living one has a thread that is attached.
        matches!(state.life, Life::Zombie(_)) && state.tracer.is_some()
    };
    // No process has it among its threads any more.
    let has_gone = {
        let family = process.family.lock();
        let mut threads = family.tracees.iter().filter_map(|task| task.user());
        threads.any(|thread| thread.trace().is_gone())
    };
    let all = [
        (is_traced, "it is traced"),
        (has_gone, "it has yet to collect a thread that it traced"),
        (
            process.waits_for_others(),
            "it ends only once others have waited",
        ),
    ];
    those_there(all)
}

/// The same for a thread.
fn keeps_thread(thread: &Thread) -> impl Iterator<Item = &'static str> {
    let all = [
        (thread.trace().is_attached(), "it is traced"),
        (thread.is_supervised(), "a supervisor answers for its calls"),
        (thread.is_translated(), "it is of another architecture"),
    ];
    those_there(all)
}

fn those_there<const N: usize>(
    all: [(bool, &'static str); N],
) -> impl Iterator<Item = &'static str> {
    let there = all.into_iter().filter(|(is_there, _)| *is_there);
    there.map(|(_, what)| what)
}

fn look_at_thread(thread: &Thread, lines: &mut Lines<'_>) {
    let Thread {
        // The record has these.
        started: _,
        keyrings: _,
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
        restart: _,
        resume: _,
        semaphore_wait: _,
        vfork: _,
        // These get a line, or what is in them does.
        seccomp: _,
        trace: _,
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
        // Each event has its file, which has a line. Of one that is closed there
        // is nothing to keep.
        perf: _,
        // What the thread is about to do or waits for. One that rests has
        // nothing of these, and neither has the one that asks for the next
        // kernel.
        notify: _,
        owes_memory: _,
        lacks_room: _,
        exit_requested: _,
        is_helper: _,
        resting: _,
        work: _,
        is_leaving: _,
        owes_stop: _,
        may_restart: _,
        makes_again: _,
        at: _,
        stake: _,
        end: _,
    } = thread;
    keeps_thread(thread).for_each(|what| lines.add(what));
    lines.add_if(
        !store_bypass.is_default() || !branches.is_default(),
        "it chose how its CPU speculates",
    );
    lines.add_if(
        rings.has_registered(),
        "it registered an io_uring for itself",
    );
}

/// Where the thread is.
fn look_at_places(thread: &Thread, namespaces: &Namespaces, lines: &mut Lines<'_>) {
    let top = namespaces.mounts.root();
    if let Some(fs) = thread.live_fs() {
        // The record has the third, the umask.
        let (root, working, _) = fs.all();
        for (what, path) in [("root", root), ("working", working)] {
            if let Some(why) = fs::places::in_the_way(&path) {
                let name = shown(&path.name_from(&top));
                lines.add(format_args!("its {what} directory {name} is on {why}"));
            }
        }
    }
}

fn look_at_machine(
    namespaces: &Namespaces,
    at_filter: bool,
    seen: &mut Seen,
    lines: &mut Lines<'_>,
) {
    if let Some(file) = translator() {
        let top = namespaces.mounts.root();
        if let Some(why) = why_no_file(&file, &top, None) {
            lines.add(format_args!("the translator {why}"));
        }
        look_at_kept(&file, seen, lines);
    }
    look_at_network(lines);
    if at_filter {
        look_at_filter(lines);
    }
    match bpf::record::maps_too_large() {
        Ok(maps) => maps
            .iter()
            .for_each(|map| lines.add(format_args!("BPF map {} is too large", map.number()))),
        Err(_) => lines.add("there are more BPF maps than there is memory for"),
    }
}

/// Those of a namespace that the next kernel cannot make again, with the first
/// thread that is in it or has its file.
fn look_at_mounts(mounts: &Arc<MountNs>, seen: &mut Seen, lines: &mut Lines<'_>) {
    look_at_tree(mounts, || mounts.root(), seen, lines);
}

/// The same with the names as seen from `top`.
fn look_at_tree(
    mounts: &Arc<MountNs>,
    top: impl FnOnce() -> Path,
    seen: &mut Seen,
    lines: &mut Lines<'_>,
) {
    if !seen.trees.insert(mounts.serial()) {
        return;
    }
    let top = &top();
    let mut others = Vec::new();
    let mut kept = Vec::new();
    let mut ipcs = Vec::new();
    mounts.visit_roots(|path| {
        if let Some(why) = fs::places::in_the_way(path) {
            others.push((path.name_from(top), path.filesystem_name(), why));
            return;
        }
        match nsfs::at(path) {
            Some(Namespace::Mount(own)) => kept.push(own.clone()),
            Some(Namespace::Ipc(own)) => ipcs.push(own.clone()),
            _ => {}
        }
    });
    for (name, kind, why) in others {
        lines.add(format_args!("{}, of type {kind}, is {why}", shown(&name)));
    }
    for own in &ipcs {
        look_at_ipc(own, seen, lines);
    }
    // Those are younger than this one, so this ends. There may be a long line
    // of them.
    seen.shown.append(&mut kept);
    if !mem::replace(&mut seen.is_looking, true) {
        while let Some(own) = seen.shown.pop() {
            look_at_mounts(&own, seen, lines);
        }
        seen.is_looking = false;
    }
}

/// What somebody set up in the network that the next kernel does not get.
fn look_at_network(lines: &mut Lines<'_>) {
    each_net(lines, |net, lines| {
        config::start::changes(net)
            .iter()
            .for_each(|line| lines.add(OfNet(net, line)));
        match tcp::record::in_the_way(net) {
            Ok(all) => all.iter().for_each(|why| {
                lines.add(OfNet(net, format_args!("there is a connection {why}")));
            }),
            Err(_) => lines.add(OfNet(net, "there are connections that come and go")),
        }
    });
}

fn each_net(lines: &mut Lines<'_>, look: impl Fn(&Net, &mut Lines<'_>)) {
    match namespace::net::all() {
        Ok(all) => all.iter().for_each(|net| look(net, lines)),
        Err(_) => lines.add("there are more network namespaces than there is memory for"),
    }
}

/// A line about something in a network namespace.
struct OfNet<'a, T>(&'a Net, T);

impl<T: Display> Display for OfNet<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self(net, line) = self;
        line.fmt(f)?;
        match net.is_initial() {
            true => Ok(()),
            false => write!(f, ", in the network namespace {}", net.origin.inode),
        }
    }
}

/// The files of rules that the next kernel cannot find, with the first process
/// that has the domain, or a file or socket of one that had it.
fn look_at_domain(domain: Option<&Domain>, seen: &mut Seen, lines: &mut Lines<'_>) {
    for layer in domain.map_or(&[][..], Domain::layers) {
        let address = Arc::as_ptr(layer).addr();
        if seen.layers.insert(address, layer.clone()).is_some() {
            continue;
        }
        for (pin, _) in layer.files() {
            if let Some((name, why)) = fs::places::rule_in_the_way(pin) {
                let name = shown(&name);
                lines.add(format_args!("a Landlock rule is on {name}, in {why}"));
            }
            reschedule_if_needed();
        }
    }
}

fn look_at_filter(lines: &mut Lines<'_>) {
    each_net(lines, |net, lines| {
        if let Some(why) = netfilter::record::in_the_way(net) {
            lines.add(OfNet(net, why));
        }
    });
}

/// The objects of a namespace that the record has no place for, with the first
/// thread that is in it, sees its file or maps one of its segments.
fn look_at_ipc(ipc: &ipc::Namespace, seen: &mut Seen, lines: &mut Lines<'_>) {
    if !seen.ipcs.insert(ipc.origin.inode) {
        return;
    }
    if let Some(what) = ipc.in_the_way().or_else(|| ipc.mqueue.in_the_way()) {
        lines.add(format_args!("there is {what}"));
    }
}

fn look_at_files(thread: &Thread, seen: &mut Seen, lines: &mut Lines<'_>) {
    let Some(files) = thread.live_files() else {
        return;
    };
    if !is_new(&mut seen.files, &files) {
        return;
    }
    let top = match thread.live_namespaces() {
        Some(namespaces) => namespaces.mounts.root(),
        None => return,
    };
    let root = thread.live_fs().map(|fs| fs.root());
    for (number, file) in open_files(&files) {
        if let Some(why) = why_no_file(&file, &top, root.as_ref()) {
            lines.add(format_args!("descriptor {number} {why}"));
        }
        look_at_kept(&file, seen, lines);
        if let Some(queue) = file.ops_as::<native::Queue>() {
            look_at_served(&queue, number, seen, lines);
        }
        if file.is_ops::<unix::Socket>() {
            let whose = format_args!("descriptor {number}");
            look_through(file, &whose, &top, root.as_ref(), seen, lines);
        }
    }
}

/// The connections of the queue behind descriptor `number`, which need not have
/// one of their own, and whose files they are.
fn look_at_served(queue: &native::Queue, number: i32, seen: &mut Seen, lines: &mut Lines<'_>) {
    if let Some(why) = queue.why_not_kept() {
        lines.add(format_args!(
            "descriptor {number} leads to a queue that {why}"
        ));
    }
    let (mut sockets, mut files) = (Vec::new(), Vec::new());
    let found = queue.add_connections(&mut sockets);
    if found.and_then(|()| queue.add_files(&mut files)).is_err() {
        lines.add(format_args!(
            "descriptor {number} leads to more connections than there is memory for"
        ));
    }
    for file in &files {
        look_at_kept(file, seen, lines);
    }
    sockets.extend(files.iter().filter_map(|file| file.ops_as()));
    sockets.sort_unstable_by_key(Arc::as_ptr);
    sockets.dedup_by(|one, next| Arc::ptr_eq(one, next));
    for why in sockets.iter().filter_map(|socket| socket.why_not_kept()) {
        lines.add(format_args!(
            "descriptor {number} leads to a connection that {why}"
        ));
    }
}

/// What is on its way through the socket behind `whose` file, or through one that
/// this leads to. Each gets its line once.
fn look_through(
    file: Arc<OpenFile>,
    whose: &dyn Display,
    top: &Path,
    root: Option<&Path>,
    seen: &mut Seen,
    lines: &mut Lines<'_>,
) {
    // A program may close any of it meanwhile, and whoever is at the other end
    // has to hear of that, so it goes with this descriptor.
    let mut reached = Reached::default();
    // The files that descriptors lead to have a line there.
    if reached.add(file, &mut seen.reached).is_err() {
        lines.add(format_args!(
            "{whose} leads to more sockets than there is memory for"
        ));
    }
    for file in reached.files.iter().skip(1) {
        if let Some(why) = why_no_file(file, top, root) {
            lines.add(format_args!("a file on its way through {whose} {why}"));
        }
        look_at_kept(file, seen, lines);
    }
    for socket in &reached.sockets {
        look_at_domain(socket.domain(), seen, lines);
        let Some(bound) = socket.found_at() else {
            continue;
        };
        // Nobody else may be in the namespace of that any more.
        if let Some(why) = fs::places::in_the_way(&bound) {
            let name = shown(&bound.name_from(top));
            lines.add(format_args!("{whose} leads to {name}, on {why}"));
        }
    }
}

/// The same as [`look_at_mounts`] and [`look_at_ipc`] for the namespace or the
/// tree of mounts that `file` keeps, and [`look_at_domain`] for those whose
/// credentials it has.
fn look_at_kept(file: &OpenFile, seen: &mut Seen, lines: &mut Lines<'_>) {
    for cred in files::credentials(file) {
        look_at_domain(cred.domain.as_ref(), seen, lines);
    }
    // Another thread may put the tree somewhere meanwhile, and its mounts are
    // seen from there then.
    if let Some((tree, path)) = file.tree().zip(file.path()) {
        look_at_tree(tree, || path.clone(), seen, lines);
    }
    if let Some(own) = file.ops_as::<NsFile>() {
        match own.namespace() {
            Namespace::Mount(mounts) => look_at_mounts(mounts, seen, lines),
            Namespace::Ipc(ipc) => look_at_ipc(ipc, seen, lines),
            _ => {}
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

/// What the record has no place for in an open file, whose name is as seen from
/// `top`. It is one of a program whose root is `root`.
fn why_no_file(file: &OpenFile, top: &Path, root: Option<&Path>) -> Option<String> {
    if let Some(inotify) = file.ops_as::<Inotify>() {
        return inotify.why_not_left();
    }
    if let Some(ring) = uring::record::of(file) {
        let why = uring::record::in_the_way(&ring)?;
        return Some(format!("leads to an io_uring {why}"));
    }
    if let Some(why) = file.ops_as::<Queue>().and_then(|own| own.why_not_left()) {
        return Some(format!("leads to {why}"));
    }
    if is_kept(file) {
        let (kind, why) = if let Some(socket) = file.ops_as::<TcpSocket>() {
            ("TCP", socket.why_not_kept())
        } else if let Some(socket) = file.ops_as::<UdpSocket>() {
            ("UDP", socket.why_not_kept())
        } else if let Some(socket) = file.ops_as::<RawSocket>() {
            ("raw", socket.why_not_kept())
        } else {
            let socket = file.ops_as::<NetlinkSocket>()?;
            ("netlink", socket.why_not_kept())
        };
        return why.map(|why| format!("leads to a {kind} socket that {why}"));
    }
    let name = || {
        let name = file.path().map(|path| path.name_from(top));
        shown(&name.unwrap_or_else(|| file.anonymous_name()))
    };
    if file.ops_as::<NsFile>().is_some() {
        let path = file.path()?;
        let is_shown = nsfs::mount_id() != Some(path.mount_id());
        let why = is_shown.then(|| fs::places::in_the_way(path)).flatten()?;
        return Some(format!("leads to {}, on {why}", name()));
    }
    let disk = file.ops_as::<BlockFile>();
    if let Some(why) = disk.and_then(|disk| disk.why_not_left()) {
        return Some(format!("leads to {}, {why}", name()));
    }
    let written = written::of(file);
    if let Some(written) = &written {
        let has_other_names = || {
            let is_same = root.is_none_or(|root| root.same(&super::current().thread().fs().root()));
            (written.is_in_pieces() && !is_same).then_some("half read from another root")
        };
        if let Some(why) = written.why_not_left().or_else(has_other_names) {
            return Some(format!("leads to {}, {why}", name()));
        }
    }
    let has_ops = || {
        let rdev = file.path().map(|path| path.metadata().rdev);
        file.is_ops::<TerminalFile>()
            || file.is_ops::<MasterFile>()
            || file.is_ops::<TunFile>()
            || file.is_ops::<Queue>()
            || file.is_ops::<fuse::Device>()
            || file.is_ops::<BlockFile>()
            || rdev.is_some_and(|rdev| dev::opened_before(rdev).is_some())
    };
    let path = match file.path() {
        Some(path)
            if file.ops().is_none() || written.is_some() || pipe::is_pipe(file) || has_ops() =>
        {
            path
        }
        _ => return Some(format!("leads to {}", name())),
    };
    let why = fs::places::in_the_way(path).or_else(|| file.why_not_left())?;
    Some(format!("leads to {}, on {why}", name()))
}

/// Whether the record has a place for what `file` leads to, which is not a
/// terminal and has no place in a filesystem.
fn is_kept(file: &OpenFile) -> bool {
    let has_place = pipe::is_pipe(file)
        || file.is_ops::<EventFd>()
        || file.is_ops::<TimerFd>()
        || file.is_ops::<PidFd>()
        // What it leads to has lines of its own.
        || file.is_ops::<unix::Socket>()
        || file.is_ops::<SignalFd>()
        || file.is_ops::<TcpSocket>()
        || file.is_ops::<UdpSocket>()
        || file.is_ops::<RawSocket>()
        || file.is_ops::<PacketSocket>()
        || file.is_ops::<NetlinkSocket>()
        || file.is_ops::<Epoll>()
        || file.is_ops::<native::Queue>();
    (has_place || bpf::record::behind(file).is_some()) && file.path().is_none()
}

fn look_at_memory(thread: &Thread, seen: &mut Seen, lines: &mut Lines<'_>) -> Result<(), Errno> {
    let Some(mm) = thread.live_mm() else {
        return Ok(());
    };
    if !is_new(&mut seen.memory, &mm) {
        return Ok(());
    }
    let Mm {
        // The record has these.
        core: _,
        exec_gain: _,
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
    let (mut count, mut has_segments, mut has_domains) = (0, false, false);
    let mappings = mm.with(|space| {
        let odd = space.vmas().filter_map(|vma| {
            count += 1;
            has_segments |= matches!(vma.name, VmaName::Segment(_));
            has_domains |= domains_of(vma).next().is_some();
            let why = why_not(vma)?;
            Some((vma.start.as_u64(), vma.end.as_u64(), why))
        });
        odd.collect::<Vec<_>>()
    });
    let is_full = count > Space::MOST_MAPPINGS;
    lines.add_if(is_full, "it has more mappings than the next kernel takes");
    let mut domains = Vec::new();
    if has_domains {
        gather(&mut domains, |take| {
            mm.with(|space| space.vmas().flat_map(domains_of).for_each(|own| take(&own)));
        })?;
    }
    for domain in &domains {
        look_at_domain(Some(domain), seen, lines);
    }
    let mut shown = Vec::new();
    if has_segments {
        gather(&mut shown, |take| {
            mm.with(|space| ipc::record::shown_in(space).for_each(take));
        })?;
    }
    for ipc in &shown {
        look_at_ipc(ipc, seen, lines);
    }
    for (start, end, why) in mappings {
        lines.add(format_args!("{start:x}-{end:x} {why}"));
    }
    if !aio.is_empty() && look_at_requests(thread, aio, seen, lines).is_err() {
        lines.add("it has more requests of io_submit than there is memory for");
    }
    Ok(())
}

/// The requests of io_submit that wait for a file, which no descriptor may lead
/// to. The others are over before the thread rests.
fn look_at_requests(
    thread: &Thread,
    contexts: &Contexts,
    seen: &mut Seen,
    lines: &mut Lines<'_>,
) -> Result<(), Errno> {
    const WHOSE: &str = "a request of io_submit";
    let Some(namespaces) = thread.live_namespaces() else {
        return Ok(());
    };
    let top = namespaces.mounts.root();
    let root = thread.live_fs().map(|fs| fs.root());
    for (_, context) in contexts.all()? {
        let all = context.waiting()?;
        lines.add_if(all.len() > Requests::MOST, TOO_MANY);
        for waiting in all {
            if let Some(why) = waiting.why_not() {
                lines.add(format_args!("{WHOSE} {why}"));
            }
            if let Some(why) = why_no_file(&waiting.file, &top, root.as_ref()) {
                lines.add(format_args!("{WHOSE} waits for what {why}"));
            }
            look_at_kept(&waiting.file, seen, lines);
            if waiting.file.is_ops::<unix::Socket>() {
                look_through(waiting.file, &WHOSE, &top, root.as_ref(), seen, lines);
            }
        }
    }
    Ok(())
}

/// Those of whoever opened the file that a mapping keeps open.
fn domains_of(vma: &Vma) -> impl Iterator<Item = Domain> + '_ {
    let all = vma.keeps_open().into_iter();
    let all = all.flat_map(|open| files::credentials(open));
    all.filter_map(|cred| cred.domain.clone())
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
    let object = match backing {
        Backing::Object { object, .. } => object,
        Backing::Anonymous => {
            return (*sharing == Sharing::Shared).then_some("is mapped as shared")
        }
    };
    let has_place = object.memory().is_some()
        || object.kept().is_some()
        || object.ring().is_some()
        || object.pool().is_some();
    if has_place {
        return None;
    }
    let (Some(place), Some(_)) = (object.file(), object.open_file()) else {
        return Some("maps what is no file");
    };
    if let Some(open) = vma.keeps_open() {
        if open.why_not_left().is_some() {
            return Some("maps a file that the next kernel cannot open");
        }
    }
    fs::places::in_the_way(place).map(|_| "maps a file that the next kernel cannot find")
}
