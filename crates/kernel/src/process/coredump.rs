//! Core dumps: what is left of a process that a signal such as `SIGSEGV`
//! ends, as an ELF file that a debugger opens.
//!
//! The thread that takes the signal writes it. The process counts as ending
//! from then on, so the others come to their end, where they put down their
//! registers and wait: nothing of the memory changes, and nothing of the
//! process goes away before the file is complete. Only `SIGKILL` gets to the
//! writing thread, and cuts the file short.

use alloc::{boxed::Box, string::String, sync::Arc, vec, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use ::paged::Row;
use abi::{
    coredump::{COREDUMP_KERNEL, COREDUMP_REJECT},
    ptrace::{ElfPrpsinfo, ElfPrstatusHead, NoteType},
    AtFlags, Errno, OpenFlags, Pod, Rlimit, Siginfo, Signal, Timeval, AT_FDCWD,
};
use coredump::{Core, Facts, File, Filter, Mapping, Memory, Pattern, Target};
use handover::parts;
use vfs::{Caller, FdTable, FileType, FsContext, OpenFile};

use self::server::Server;
use super::{
    current, init,
    limits::{MIN_CORE, RLIMIT_CORE, RLIMIT_FSIZE},
    signal,
    trace::{self, memory},
    ExitStatus, Life, Mm, Pid, Process, Thread,
};
use crate::{
    arch::{CurrentArch, Debug, Registers, TrapFrame},
    cgroup, fs, log,
    mm::{
        user::{AddressSpace, Backing, Protection, Sharing, Traits, Vma, VmaName},
        VirtAddr, PAGE_SIZE,
    },
    namespace::Namespaces,
    percpu, pipe,
    sched::{self, Task},
    sync::IrqSpinLock,
    time,
};

mod server;

/// How much of the memory goes into the file at once.
const CHUNK: usize = 16 * PAGE_SIZE;

static PATTERN: IrqSpinLock<Option<Vec<u8>>> = IrqSpinLock::new(None);
/// `/proc/sys/kernel/core_uses_pid`: the name of a file gets the pid even if
/// the pattern does not say so.
pub static USES_PID: AtomicBool = AtomicBool::new(false);
/// `/proc/sys/kernel/core_pipe_limit`: how many processes may dump core to a
/// program at a time, each of which waits for its program to be done. For 0
/// there is no limit, and none waits.
pub static PIPE_LIMIT: AtomicU32 = AtomicU32::new(0);
/// The processes that dump core to a program.
static PIPING: AtomicU32 = AtomicU32::new(0);

/// `/proc/sys/kernel/core_pattern`.
pub fn pattern() -> Vec<u8> {
    let pattern = PATTERN.lock();
    pattern.as_deref().unwrap_or(Pattern::DEFAULT).to_vec()
}

/// Takes the first line of `text` for the pattern, as far as Linux has room
/// for it. One that names a socket takes a caller who sees the first
/// process's tree of files, where the socket is looked for.
pub fn set_pattern(text: &[u8]) -> Result<(), Errno> {
    let line = text.split(|&byte| byte == b'\n' || byte == 0).next();
    let line = line.unwrap_or_default();
    let line = &line[..line.len().min(Pattern::MAX - 1)];
    let pattern = Pattern::new(line);
    if pattern.is_server() {
        let own = current().thread().namespaces();
        let is_first =
            surroundings().is_some_and(|(_, first)| Arc::ptr_eq(&own.mounts, &first.mounts));
        if !is_first || !pattern.is_valid() {
            return Err(Errno::EINVAL);
        }
    }
    *PATTERN.lock() = Some(line.to_vec());
    Ok(())
}

/// Who gets to see the memory of a process, as `PR_GET_DUMPABLE` numbers it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Dumpable {
    /// Nobody but who has `CAP_SYS_PTRACE`.
    No = 0,
    /// Others of its user, and it dumps core as that user.
    ToUser = 1,
    /// Nobody, but it dumps core to a program or a file of root's.
    ToRoot = 2,
}

impl Dumpable {
    fn from_raw(raw: u32) -> Option<Dumpable> {
        [Dumpable::No, Dumpable::ToUser, Dumpable::ToRoot]
            .into_iter()
            .find(|&dumpable| dumpable as u32 == raw)
    }
}

/// `/proc/sys/fs/suid_dumpable`: what becomes of a process that gains or
/// changes privileges.
static GUARD: AtomicU32 = AtomicU32::new(Dumpable::No as u32);

pub fn guard() -> u32 {
    GUARD.load(Ordering::Relaxed)
}

pub fn set_guard(value: u32) -> Result<(), Errno> {
    let guard = Dumpable::from_raw(value).ok_or(Errno::EINVAL)?;
    GUARD.store(guard as u32, Ordering::Relaxed);
    Ok(())
}

/// What is said about dumps of an address space, by whichever process of
/// those that share it.
pub struct Choice {
    dumpable: AtomicU32,
    /// `/proc/<pid>/coredump_filter`.
    filter: AtomicU32,
}

impl Default for Choice {
    fn default() -> Choice {
        Choice {
            dumpable: AtomicU32::new(Dumpable::ToUser as u32),
            filter: AtomicU32::new(Filter::DEFAULT.0),
        }
    }
}

impl Choice {
    pub fn dumpable(&self) -> Dumpable {
        let raw = self.dumpable.load(Ordering::Relaxed);
        Dumpable::from_raw(raw).expect("only known values are stored")
    }

    pub fn set_dumpable(&self, dumpable: Dumpable) {
        self.dumpable.store(dumpable as u32, Ordering::Relaxed);
    }

    /// The memory is not its user's alone any more.
    pub fn guard(&self) {
        self.dumpable.store(guard(), Ordering::Relaxed);
    }

    pub fn filter(&self) -> Filter {
        Filter(self.filter.load(Ordering::Relaxed))
    }

    pub fn set_filter(&self, filter: Filter) {
        self.filter.store(filter.0, Ordering::Relaxed);
    }

    /// What [`Choice::dumpable`] and [`Choice::filter`] were under the last
    /// kernel. None for a choice that there is not.
    pub(super) fn arrived(dumpable: u32, filter: u32) -> Option<Choice> {
        Dumpable::from_raw(dumpable).map(|dumpable| Choice {
            dumpable: AtomicU32::new(dumpable as u32),
            filter: AtomicU32::new(filter),
        })
    }

    /// The memory of a child, and of the next program, starts with what
    /// `other` has.
    pub(super) fn inherit(&self, other: &Choice) {
        self.set_dumpable(other.dumpable());
        self.set_filter(other.filter());
    }
}

/// The core dump whose process a program or a server got a descriptor of.
/// It outlives the memory.
#[derive(Default)]
pub struct Told {
    /// The signal and `si_code` that it is for.
    cause: AtomicU64,
    dumpable: AtomicU32,
}

impl Told {
    pub fn cause(&self) -> Option<(u32, u32)> {
        let cause = self.cause.load(Ordering::Acquire);
        (cause != 0).then_some((cause as u32, (cause >> 32) as u32))
    }

    /// Whom the dump was for, once there is a [`Told::cause`].
    pub fn dumpable(&self) -> Option<Dumpable> {
        self.cause()?;
        Dumpable::from_raw(self.dumpable.load(Ordering::Relaxed))
    }

    /// That for the record.
    pub fn recorded(&self) -> Option<parts::Dump> {
        let (signal, code) = self.cause()?;
        Some(parts::Dump {
            signal,
            code,
            dumpable: self.dumpable.load(Ordering::Relaxed),
        })
    }

    /// The opposite of [`Told::recorded`]. None if there is no such dump.
    pub fn arrived(left: Option<&parts::Dump>) -> Option<Told> {
        let Some(left) = left else {
            return Some(Told::default());
        };
        // Without `..`, as whoever adds a field has to see to it here.
        let parts::Dump {
            signal,
            code,
            dumpable,
        } = *left;
        Dumpable::from_raw(dumpable).filter(|_| signal != 0)?;
        Some(Told {
            cause: AtomicU64::new(u64::from(signal) | u64::from(code) << 32),
            dumpable: AtomicU32::new(dumpable),
        })
    }

    fn tell(&self, info: &Siginfo, dumpable: Dumpable) {
        let cause = u64::from(info.si_signo as u32) | (u64::from(info.si_code as u32) << 32);
        self.dumpable.store(dumpable as u32, Ordering::Relaxed);
        self.cause.store(cause, Ordering::Release);
    }
}

/// A process that dumps core.
pub(super) struct Dump {
    /// `SIGKILL` came.
    killed: bool,
    /// The other threads, which wait until it is written.
    threads: Row<Standing>,
}

impl Dump {
    /// Has the writer stop early.
    pub(super) fn kill(&mut self) {
        self.killed = true;
    }

    /// Whether nothing has cut it short.
    pub(super) fn goes_on(&self) -> bool {
        !self.killed
    }
}

/// A thread that does not run any more, with what it had in its registers.
struct Standing {
    task: Arc<Task>,
    registers: Box<Registers>,
}

impl Standing {
    /// The calling thread, which entered the kernel with `frame`.
    fn own(task: &Arc<Task>, frame: &TrapFrame) -> Standing {
        Standing {
            task: task.clone(),
            registers: Box::new(trace::own_registers(frame)),
        }
    }

    fn thread(&self) -> &Thread {
        self.task.user().expect("a user task")
    }
}

/// Whether the calling `thread` writes a core dump that nothing has cut
/// short, so that no signal interrupts what it waits for.
pub(super) fn goes_on(thread: &Thread) -> bool {
    let state = thread.process().state.lock();
    state.dump_writer == Some(thread.tid())
        && state.dump.as_ref().is_some_and(|dump| dump.goes_on())
}

/// Has the calling thread, which is about to end, wait while its process
/// dumps core.
pub(super) fn park(task: &Arc<Task>) {
    let thread = task.user().expect("a user task");
    let process = thread.process();
    {
        let state = process.state.lock();
        if state.dump.is_none() || state.dump_writer == Some(thread.tid()) {
            return;
        }
    }
    // SAFETY: the thread's own frame stays until it has ended.
    let standing = Standing::own(task, unsafe { &*task.trap_frame() });
    {
        let mut state = process.state.lock();
        let Some(dump) = &mut state.dump else {
            return;
        };
        dump.threads.push_back(standing);
    }
    process.thread_exited.wake_all();
    process
        .resumed
        .wait_until(|| process.state.lock().dump.is_none().then_some(()));
}

/// Where the core dump of a process goes.
enum Destination {
    /// The name of a file, and whether root makes it, for a process that is
    /// not its user's to look into.
    File(Vec<u8>, bool),
    Program(Vec<Vec<u8>>, bool),
    Server(Vec<u8>, bool),
}

/// Ends the process of the calling thread for the signal in `info`, which the
/// thread took at `frame`, and writes its core dump if there is to be one.
/// Reports whether it did; the thread ends the process either way.
pub(super) fn dump(task: &Arc<Task>, frame: &TrapFrame, info: &Siginfo) -> bool {
    let thread = task.user().expect("a user task");
    let process = thread.process();
    // Nobody here knows the registers of a program that is translated.
    if thread.is_translated() {
        return false;
    }
    let Some(destination) = destination(thread, info) else {
        return false;
    };
    let signal = Signal(info.si_signo as u32);
    if !begin(process, thread.tid(), signal) {
        return false;
    }
    let threads = gather(process, Standing::own(task, frame));
    let dumped = open_and_write(process, destination, threads, info);
    {
        let mut state = process.state.lock();
        let killed = state.dump.take().is_some_and(|dump| dump.killed);
        state.life = Life::Exiting(match killed {
            true => ExitStatus::Killed {
                signal: Signal::SIGKILL,
                core: false,
            },
            false => ExitStatus::Killed {
                signal,
                core: dumped,
            },
        });
    }
    process.resumed.wake_all();
    dumped
}

/// Where `core_pattern` has the core dump of `thread` go. `None` if it leaves
/// none.
fn destination(thread: &Thread, info: &Siginfo) -> Option<Destination> {
    let process = thread.process();
    let mm = thread.live_mm()?;
    let dumpable = mm.core.dumpable();
    let limit = process.soft_limit(RLIMIT_CORE);
    let text = pattern();
    let pattern = Pattern::new(&text);
    // A limit of 1 is how the program that takes core dumps keeps from
    // leaving one of its own.
    let allowed = match pattern.is_program() {
        true => limit != 1,
        false => pattern.is_server() || limit >= MIN_CORE,
    };
    if dumpable == Dumpable::No || !allowed {
        return None;
    }
    let program = mm.with(|space| space.image().exe.clone());
    let program = program.map(|path| path.name_from(&thread.fs().root()));
    let cred = thread.cred();
    let target = pattern.expand(
        &Facts {
            pid: process.identity().own(),
            global_pid: process.pid(),
            tid: thread.shown_tid(),
            global_tid: thread.tid(),
            uid: cred.uid,
            gid: cred.gid,
            dumpable: dumpable as u32,
            signal: info.si_signo as u32,
            time: time::realtime().as_secs(),
            limit,
            cpu: percpu::this().id,
            host: &thread.namespaces().uts.host.get(),
            comm: &thread.comm(),
            program: program.as_deref(),
        },
        USES_PID.load(Ordering::Relaxed),
    );
    match target {
        Some(Target::File(name)) => {
            let guarded = dumpable == Dumpable::ToRoot;
            // The process could choose what a relative name leads to.
            if guarded && !name.starts_with(b"/") {
                log!(
                    Warning,
                    "Epitaph core dump: process {} needs core_pattern to be a program or an \
                     absolute path",
                    process.pid()
                );
                return None;
            }
            Some(Destination::File(name, guarded))
        }
        Some(Target::Program(arguments, pidfd)) => Some(Destination::Program(arguments, pidfd)),
        Some(Target::Server(path, says)) => Some(Destination::Server(path, says)),
        None => None,
    }
}

/// Has every other thread of `process` come to its end. `false` if something
/// else ends the process already.
fn begin(process: &Process, writer: Pid, signal: Signal) -> bool {
    {
        let mut state = process.state.lock();
        if matches!(state.life, Life::Exiting(_) | Life::Zombie(_)) {
            return false;
        }
        state.life = Life::Exiting(ExitStatus::Killed {
            signal,
            core: false,
        });
        state.dump_writer = Some(writer);
        state.dump = Some(Box::new(Dump {
            killed: false,
            threads: Row::new(),
        }));
    }
    process.resumed.wake_all();
    // One that runs a new program gives that up.
    process.thread_exited.wake_all();
    signal::wake_all(process);
    true
}

/// Waits until the other threads stand, and returns all, `own` first.
fn gather(process: &Process, own: Standing) -> Vec<Standing> {
    process.thread_exited.wait_until(|| {
        let others = process.with_threads(|threads| threads.len()) - 1;
        let state = process.state.lock();
        let dump = state.dump.as_ref().expect("only the writer ends it");
        (dump.threads.len() >= others).then_some(())
    });
    let mut others = match &mut process.state.lock().dump {
        Some(dump) => core::mem::take(&mut dump.threads),
        None => Row::new(),
    };
    let mut threads = vec![own];
    threads.extend(core::iter::from_fn(|| others.pop_front()));
    threads
}

/// Keeps for descriptors of the calling `process` what it dumps core for.
fn tell(process: &Process, info: &Siginfo) {
    let dumpable = current().thread().mm().core.dumpable();
    process.controls.dumped.tell(info, dumpable);
}

fn open_and_write(
    process: &Arc<Process>,
    destination: Destination,
    threads: Vec<Standing>,
    info: &Siginfo,
) -> bool {
    match destination {
        Destination::File(name, guarded) => {
            let Some(file) = create(threads[0].thread(), &name, guarded) else {
                return false;
            };
            let limit = process.soft_limit(RLIMIT_CORE);
            let mut output = Output::new(process, &file, Some(limit));
            write(&mut output, process, &threads, info)
        }
        Destination::Program(arguments, pidfd) => {
            let limit = PIPE_LIMIT.load(Ordering::Relaxed);
            let others = PIPING.fetch_add(1, Ordering::Relaxed);
            let dumped = if limit != 0 && others >= limit {
                log!(
                    Warning,
                    "Epitaph core dump: process {} is over core_pipe_limit",
                    process.pid()
                );
                false
            } else {
                match start_program(arguments, pidfd.then_some((process, info))) {
                    Some(stdin) => {
                        let mut output = Output::new(process, &stdin, None);
                        let dumped = write(&mut output, process, &threads, info);
                        if limit != 0 {
                            // It may still look into the process.
                            pipe::finish(stdin);
                        }
                        dumped
                    }
                    None => false,
                }
            };
            PIPING.fetch_sub(1, Ordering::Relaxed);
            dumped
        }
        Destination::Server(path, says) => {
            tell(process, info);
            let server = match Server::connect(&path, says) {
                Ok(Some(server)) if !server.wants(COREDUMP_REJECT) => server,
                Ok(_) => return false,
                Err(err) => {
                    log!(
                        Warning,
                        "Epitaph core dump: no connection to {}: {err:?}",
                        String::from_utf8_lossy(&path)
                    );
                    return false;
                }
            };
            if server.wants(COREDUMP_KERNEL) {
                let mut output = Output::new(process, &server.file, None);
                if !write(&mut output, process, &threads, info) {
                    return false;
                }
            }
            server.finish();
            true
        }
    }
}

/// Makes the file `name`, in place of one that is there, as the user of
/// `thread`. For a `guarded` process root makes it, where its own root
/// directory is, and only if there is none.
fn create(thread: &Thread, name: &[u8], guarded: bool) -> Option<Arc<OpenFile>> {
    let fs_context = match guarded {
        true => surroundings()?.0,
        false => thread.fs(),
    };
    let mut cred = (*thread.cred()).clone();
    if guarded {
        cred.fsuid = 0;
    }
    let caller = Caller {
        fs: &fs_context,
        files: &thread.files(),
        cred: &Arc::new(cred),
    };
    let vfs = fs::vfs();
    if !guarded {
        // If nothing can be done about one, opening the file says so.
        let _ = vfs.unlinkat(&caller, AT_FDCWD, name, AtFlags::empty());
    }
    let flags =
        OpenFlags::O_CREAT | OpenFlags::O_EXCL | OpenFlags::O_WRONLY | OpenFlags::O_NOFOLLOW;
    let file = vfs.open(&caller, AT_FDCWD, name, flags, 0o600).ok()?;
    // Some filesystems make a file that others may read, or of another user.
    let meta = file.path()?.metadata();
    let private = meta.file_type == FileType::Regular
        && meta.nlink == 1
        && meta.uid == caller.cred.fsuid
        && meta.perm & 0o677 == 0o600;
    private.then_some(file)
}

/// The root directory and the namespaces that the first thread of process 1
/// has, where what the kernel itself does for a core dump happens.
fn surroundings() -> Option<(Arc<FsContext>, Arc<Namespaces>)> {
    let task = super::find(1)?.thread(1)?;
    let thread = task.user()?;
    Some((
        Arc::new(thread.live_fs()?.fork()),
        thread.live_namespaces()?,
    ))
}

/// Starts the program that `arguments` name as root's, and returns what it
/// reads from its standard input. `None` if there is no such program.
fn start_program(
    arguments: Vec<Vec<u8>>,
    target: Option<(&Arc<Process>, &Siginfo)>,
) -> Option<Arc<OpenFile>> {
    let (reader, writer) = pipe::new().ok()?;
    let reader = OpenFile::anonymous(reader, OpenFlags::O_RDONLY).ok()?;
    let writer = OpenFile::anonymous(writer, OpenFlags::O_WRONLY).ok()?;
    let files = Arc::new(FdTable::new(vfs::DEFAULT_NOFILE));
    files.insert(reader, false).ok()?;
    if let Some((process, info)) = target {
        let pidfd = crate::pidfd::PidFd::of_process(process.clone());
        let file = OpenFile::anonymous(Arc::new(pidfd), OpenFlags::O_RDWR).ok()?;
        files.insert_at(3, file, false).ok()?;
        tell(process, info);
    }
    let limit = Rlimit {
        rlim_cur: 1,
        rlim_max: 1,
    };
    let runs = init::run_program(arguments, files, surroundings()?, move |process| {
        let _ = process.set_rlimit(RLIMIT_CORE, limit);
    });
    runs.then_some(writer)
}

/// The file or the pipe that a core dump goes to.
struct Output<'a> {
    process: &'a Process,
    file: &'a OpenFile,
    /// How much of it there may be, for a file. A pipe takes what comes.
    limit: Option<u64>,
    /// Where the next byte goes.
    offset: u64,
    written: u64,
    /// Zeros to come before that byte, for which a file leaves a hole.
    gap: u64,
}

impl Output<'_> {
    fn new<'a>(process: &'a Process, file: &'a OpenFile, limit: Option<u64>) -> Output<'a> {
        Output {
            process,
            file,
            limit,
            offset: 0,
            written: 0,
            gap: 0,
        }
    }

    /// Appends `bytes`. `false` once there is no point in going on.
    fn put(&mut self, bytes: &[u8]) -> bool {
        if self.limit.is_some() {
            self.offset += core::mem::take(&mut self.gap);
        } else {
            while self.gap > 0 {
                let zeros = &[0; PAGE_SIZE][..self.gap.min(PAGE_SIZE as u64) as usize];
                if !self.write(zeros) {
                    return false;
                }
                self.gap -= zeros.len() as u64;
            }
        }
        self.write(bytes)
    }

    fn write(&mut self, mut bytes: &[u8]) -> bool {
        let len = bytes.len() as u64;
        if let Some(limit) = self.limit {
            let end = self.process.soft_limit(RLIMIT_FSIZE);
            if self.written + len > limit || self.offset + len > end {
                return false;
            }
        }
        let current = current();
        while !bytes.is_empty() {
            let _ = cgroup::memory::settle(cgroup::memory::Holds::Something);
            if !goes_on(current.thread()) {
                return false;
            }
            let written = match self.limit {
                Some(_) => self.file.pwrite(bytes, self.offset as i64),
                None => self.file.write(bytes),
            };
            match written {
                Ok(0) | Err(_) => return false,
                Ok(written) => {
                    bytes = &bytes[written..];
                    self.offset += written as u64;
                }
            }
        }
        self.written += len;
        true
    }

    /// Leaves out `len` bytes, which read as zeros.
    fn skip(&mut self, len: u64) {
        self.gap += len;
    }

    /// Gives the file its size if it ends in a hole.
    fn finish(&mut self) -> bool {
        if self.gap == 0 {
            return true;
        }
        self.gap -= 1;
        self.put(&[0])
    }
}

/// Writes the core dump. Reports whether there is one, if only the start of
/// it.
fn write(
    output: &mut Output,
    process: &Arc<Process>,
    threads: &[Standing],
    info: &Siginfo,
) -> bool {
    let Some(mm) = threads[0].thread().live_mm() else {
        return false;
    };
    let filter = mm.core.filter();
    let root = threads[0].thread().fs().root();
    let Some(Snapshot { mappings, files }) = snapshot(&mm, filter, &root) else {
        return false;
    };
    let notes: Vec<_> = threads
        .iter()
        .map(|standing| notes_of(standing, info))
        .collect();
    let core = Core {
        machine: process.personality().elf_machine(),
        process: describe(process, threads[0].thread(), &mm),
        signal: *info,
        auxv: &mm.with(|space| space.image().auxv.clone()),
        files: &files,
        threads: &notes,
        mappings: &mappings,
    };
    let mut buffer = vec![0; CHUNK];
    if core.write(&mut |piece| output.put(piece)) {
        let all =
            (core.mappings().iter()).all(|mapping| write_memory(output, &mm, mapping, &mut buffer));
        if all {
            output.finish();
        }
    }
    true
}

/// What `struct elf_prpsinfo` says of `process`, whose `thread` took the
/// signal.
fn describe(process: &Process, thread: &Thread, mm: &Mm) -> ElfPrpsinfo {
    let (group, cred, ns) = (process.group(), thread.cred(), process.pid_ns());
    let arguments = mm.with(|space| space.image().args.clone());
    let mut command = [0; 80];
    let len = (command.len() - 1).min(arguments.end.saturating_sub(arguments.start) as usize);
    let len = memory::peek(mm, arguments.start, &mut command[..len], false);
    for byte in command[..len].iter_mut().filter(|byte| **byte == 0) {
        *byte = b' ';
    }
    ElfPrpsinfo {
        pr_sname: b'R',
        pr_nice: current().task().nice() as i8,
        pr_uid: cred.user_ns.shown_uid(cred.uid),
        pr_gid: cred.user_ns.shown_gid(cred.gid),
        pr_pid: process.identity().own(),
        pr_ppid: process.ppid(ns),
        pr_pgrp: ns.shown(group.pgid),
        pr_sid: ns.shown(group.sid),
        pr_fname: thread.padded_comm(),
        pr_psargs: command,
        ..ElfPrpsinfo::zeroed()
    }
}

/// The notes about one thread.
fn notes_of(standing: &Standing, info: &Siginfo) -> coredump::Thread {
    let thread = standing.thread();
    let process = thread.process();
    let (group, ns) = (process.group(), process.pid_ns());
    // The first thread stands for all.
    let used = match thread.tid() == process.pid() {
        true => process.usage(),
        false => thread.usage(&standing.task),
    };
    let children = process.children_usage();
    let time = |nanos: u64| Timeval {
        tv_sec: (nanos / 1_000_000_000) as i64,
        tv_usec: (nanos % 1_000_000_000 / 1000) as i64,
    };
    let (pending, blocked) = thread.with_signals(|signals| (signals.pending.set(), signals.mask));
    let read = |note: NoteType| {
        thread.trace().with_breakpoints_of(|breakpoints| {
            CurrentArch::read_set(note, &standing.registers, breakpoints)
        })
    };
    let there = |note: &&NoteType| CurrentArch::register_set(**note).is_some();
    coredump::Thread {
        head: ElfPrstatusHead {
            si_signo: info.si_signo,
            pr_cursig: info.si_signo as i16,
            pr_sigpend: pending,
            pr_sighold: blocked,
            pr_pid: thread.shown_tid(),
            pr_ppid: process.ppid(ns),
            pr_pgrp: ns.shown(group.pgid),
            pr_sid: ns.shown(group.sid),
            pr_utime: time(used.time.user),
            pr_stime: time(used.time.system),
            pr_cutime: time(children.time.user),
            pr_cstime: time(children.time.system),
            ..ElfPrstatusHead::zeroed()
        },
        registers: read(NoteType::NT_PRSTATUS),
        sets: (CurrentArch::OTHER_SETS.iter())
            .filter(there)
            .map(|&note| (note, read(note)))
            .collect(),
    }
}

/// What a core dump says of the memory.
struct Snapshot {
    mappings: Vec<Mapping>,
    files: Vec<File>,
}

/// How much of a mapping goes into the file.
enum Extent {
    Nothing,
    /// The first page, if an ELF file starts there.
    Header,
    Whole,
}

/// Goes over the mappings of `mm`. `None` if there is no memory to note them
/// all.
fn snapshot(mm: &Mm, filter: Filter, root: &vfs::Path) -> Option<Snapshot> {
    let mut found = Snapshot {
        mappings: Vec::new(),
        files: Vec::new(),
    };
    let mut names = 0;
    let mut next = VirtAddr::new(0);
    loop {
        let seen = mm.with(|space| {
            let vma = space.mapping_from(next)?;
            let mapping = Mapping {
                start: vma.start.as_u64(),
                end: vma.end.as_u64(),
                protection: vma.protection.to_prot(),
                dumped: 0,
            };
            let file = match &vma.backing {
                Backing::Object { object, first_page } => {
                    object.file().map(|file| (file.clone(), *first_page))
                }
                Backing::Anonymous => None,
            };
            Some((mapping, extent(space, vma, filter), file))
        });
        let Some((mut mapping, extent, file)) = seen else {
            return Some(found);
        };
        next = VirtAddr::new(mapping.end);
        mapping.dumped = match extent {
            Extent::Nothing => 0,
            Extent::Whole => mapping.end - mapping.start,
            Extent::Header => {
                let mut magic = [0; 4];
                memory::peek(mm, mapping.start, &mut magic, false);
                match magic == *b"\x7fELF" {
                    true => PAGE_SIZE as u64,
                    false => 0,
                }
            }
        };
        found.mappings.try_reserve(1).ok()?;
        found.mappings.push(mapping);
        // Past this many bytes there is no note about files.
        if let Some((file, page)) = file.filter(|_| names <= coredump::MAX_FILES) {
            let path = file.name_from(root);
            names += path.len() + 25;
            found.files.try_reserve(1).ok()?;
            found.files.push(File {
                start: mapping.start,
                end: mapping.end,
                page,
                path: path.into(),
            });
        }
    }
}

/// What of `vma`, a mapping of `space`, goes into a core dump, as Linux has
/// it.
fn extent(space: &AddressSpace, vma: &Vma, filter: Filter) -> Extent {
    match vma.name {
        VmaName::Vdso => return Extent::Whole,
        VmaName::Vvar => return Extent::Nothing,
        _ if vma.traits.contains(Traits::DONT_DUMP) => return Extent::Nothing,
        _ => {}
    }
    let whole = |memory| match filter.wants(memory) {
        true => Extent::Whole,
        false => Extent::Nothing,
    };
    let written = space.usage(vma).anonymous.pages > 0;
    let file = match &vma.backing {
        Backing::Object { object, .. } => object.file(),
        Backing::Anonymous if !written => return Extent::Nothing,
        Backing::Anonymous => return whole(Memory::AnonymousPrivate),
    };
    if vma.sharing == Sharing::Shared {
        // A file without a name is as good as none.
        let named = file.is_some_and(|file| file.metadata().nlink > 0);
        return whole(match named {
            true => Memory::FileShared,
            false => Memory::AnonymousShared,
        });
    }
    if written && filter.wants(Memory::AnonymousPrivate) || filter.wants(Memory::FilePrivate) {
        return Extent::Whole;
    }
    let first = matches!(vma.backing, Backing::Object { first_page: 0, .. });
    match first && vma.protection.contains(Protection::READ) && filter.wants(Memory::ElfHeaders) {
        true => Extent::Header,
        false => Extent::Nothing,
    }
}

/// Writes what `mapping` has in the file. Pages that nobody ever touched, and
/// those of zeros, are left out.
fn write_memory(output: &mut Output, mm: &Mm, mapping: &Mapping, buffer: &mut [u8]) -> bool {
    let current = current();
    let end = mapping.start + mapping.dumped;
    let mut at = mapping.start;
    let mut there = Vec::with_capacity(CHUNK / PAGE_SIZE);
    while at < end {
        // Nothing here waits, and the mapping may be of any size.
        sched::reschedule_if_needed();
        if !goes_on(current.thread()) {
            return false;
        }
        let next = mm.with(|space| space.first_dumpable(at..end));
        output.skip(next - at);
        at = next;
        let len = (end - at).min(CHUNK as u64) as usize;
        there.clear();
        let range = at..at + len as u64;
        mm.with(|space| space.dumpable_pages(range, &mut there));
        // Whole runs of pages go out at once.
        let mut run = 0;
        for (index, &there) in there.iter().enumerate() {
            let place = index * PAGE_SIZE;
            let page = &mut buffer[place..place + PAGE_SIZE];
            let address = at + place as u64;
            let holds = there != 0
                && memory::peek(mm, address, page, false) == PAGE_SIZE
                && page.iter().any(|&byte| byte != 0);
            if holds {
                run += PAGE_SIZE;
                continue;
            }
            if run > 0 && !output.put(&buffer[place - run..place]) {
                return false;
            }
            run = 0;
            output.skip(PAGE_SIZE as u64);
        }
        if run > 0 && !output.put(&buffer[len - run..len]) {
            return false;
        }
        at += len as u64;
    }
    true
}
