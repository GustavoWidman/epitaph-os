use alloc::{boxed::Box, format, sync::Arc, vec::Vec};
use core::{cell::Cell, sync::atomic::Ordering};

use ::paged::Row;
use abi::{ptrace::TraceEvent, AtFlags, Errno, Signal, AT_FDCWD};
use cred::{Cred, Executed, FileCaps, IdKind, UserNs, FILE_CAPS_XATTR};
use vfs::{Access, Caller, FdTable, OpenFile, Running, S_ISGID, S_ISUID};

use super::{
    coredump::Dumpable,
    current, exit, persona,
    signal::{self, SI_KERNEL, SI_USER},
    table,
    trace::{self, Seal},
    Current, Life, Mm, Pid, Process, Thread, ThreadMm,
};
use crate::{
    arch::{CurrentArch, TrapFrame, User, UserFrame},
    cgroup::memory,
    exec::{self, Credentials, ExecArgs, ExecFile, Image, Loaded, Strings},
    fs, futex,
    mm::{
        user::{
            layout::{Layout, RANDOMIZE},
            FileObject, MemoryObject,
        },
        USER_END,
    },
    perf,
    sched::{self, Task},
    sync::SpinLock,
    syscall::mount::may_give_privileges,
    uring,
};

/// How many `#!` interpreters one `execve` follows, as Linux allows.
const MAX_INTERPRETERS: usize = 5;

/// Replaces the calling process's image with the program `named`, and
/// points `frame` at its entry. Resolves `#!` scripts. A set-user-ID or
/// set-group-ID program, and one with file capabilities, starts with the
/// credentials they give. On failure the old image is untouched.
pub fn execve(
    named: Named,
    argv: Strings,
    envp: Strings,
    frame: &mut TrapFrame,
) -> Result<(), Errno> {
    let current = current();
    let thread = current.thread();
    let process = thread.process();
    thread.check_exec_limit()?;
    let confined = thread.no_new_privs();
    let Program {
        image,
        randomized,
        executed: Executed { cred, secure, .. },
        seal,
        readable,
        comm,
    } = load(thread, named, argv, envp)?;
    end_other_threads(process, current.task())?;
    let old_tid = trace::tracer_ns(thread).map_or(0, |ns| ns.shown(thread.tid()));
    if thread.tid() != process.pid() {
        trace::forget_leader(process);
        process.inherit_pid(current.task());
        trace::adopt_thread(thread);
    }

    process.delete_timers();

    // Before the program has its privileges, as its children may have been
    // made to end with any signal.
    process.runs_another();
    // The parent hears of the end of a program as of any.
    process.family.lock().exit_signal = (!process.autoreap).then_some(Signal::SIGCHLD);
    let old = thread.cred();
    let gained = old.changes_identity(&cred);
    // Another thread may have spread its filter to this one, and
    // `no_new_privs` with it, after the program's privileges were worked
    // out. It must not run with both, and the process is past going on.
    if gained && !confined && thread.no_new_privs() {
        let _ = signal::send_process(process, signal::info(Signal::SIGKILL, SI_KERNEL));
        return Err(Errno::EPERM);
    }
    if gained || secure {
        process.controls.death_signal.store(0, Ordering::Relaxed);
        thread
            .persona
            .fetch_and(!persona::UNTRUSTED, Ordering::Relaxed);
        // Whoever came to share the filesystem context since the check
        // must not move the program's root or working directory.
        let own = Arc::new(thread.fs().fork());
        drop(thread.change_resources(|resources| resources.fs.replace(own)));
    }
    if secure {
        process.cap_stack_limit();
    }
    let namespaces = thread.namespaces();
    if namespaces.changes_time() {
        thread.set_places(thread.fs(), namespaces.with_new_time());
    }

    // What is under way for the old program ends with its memory and its
    // credentials. Nothing it asked for may be made with those of the new one.
    uring::end_all();
    thread.leave_translator();
    let robust_list = thread.robust_list.swap(0, Ordering::Relaxed);
    futex::pi::leave_all(false, || {
        if robust_list != 0 {
            futex::leave_robust(&thread.mm(), thread.shown_tid() as u32, robust_list);
        }
    });
    // Who may not read the program may not either through a namespace of
    // their own.
    let owner = match readable {
        true => old.user_ns.clone(),
        false => UserNs::INITIAL,
    };
    let mm = Mm::new(image.address_space, owner);
    // The first program that the kernel starts has none before it.
    if let Some(old) = thread.live_mm() {
        exit::clear_child_word(thread, &old);
        mm.core.inherit(&old.core);
        mm.exec_gain.inherit(&old.exec_gain);
    }
    // The old memory may be another process's too, for which nothing
    // changes. So the new one is guarded before it is there to be seen, and
    // the privileges come after it.
    let dumpable = readable && !gained && old.euid == old.uid && old.egid == old.gid;
    if !dumpable {
        mm.core.guard();
    }
    mm.activate();
    let new = ThreadMm::new(mm.clone());
    if let Some(old) = thread.change_resources(|resources| resources.mm.replace(new)) {
        process.leave_memory(&old);
    }
    // Who opens an event looks whether the memory is still the same after that.
    // So one that was opened for the old program is there to be dropped here.
    perf::exec(current.task(), thread, !dumpable);
    thread.guard_branches();
    thread.set_cred(cred);
    thread.keyrings.lock().exec();
    drop(seal);
    // Without memory for its own the process, which has nothing to go back
    // to, ends.
    if let Err(err) = memory::patiently(|| thread.own_files(FdTable::fork)) {
        let _ = signal::send_process(process, signal::info(Signal::SIGKILL, SI_KERNEL));
        return Err(err);
    }
    process.state.lock().randomized = randomized;
    thread.files().close_on_exec();
    // Not before what the old program kept to itself is gone.
    if dumpable {
        mm.core.set_dumpable(Dumpable::ToUser);
    }
    let personality = image.personality as u8;
    process.personality.store(personality, Ordering::Relaxed);
    process.is_native.store(image.is_native, Ordering::Relaxed);
    thread.set_translated(image.is_translated);
    {
        let mut handlers = process.signal_handlers.lock();
        if Arc::strong_count(&handlers) > 1 {
            *handlers = handlers.copy();
        }
        handlers.reset_caught();
    }
    thread.with_signals(|signals| signals.altstack = super::NO_ALTSTACK);
    thread.rseq.forget();
    thread.finish_vfork();
    thread.set_comm(&comm);
    perf::named(current.task(), true);
    perf::mapped(thread, &thread.mm(), 0..USER_END);
    let fresh = CurrentArch::new_user_context();
    unsafe { CurrentArch::restore_user_context(&fresh) };
    thread.trace().drop_breakpoints();
    let number = frame.syscall_number();
    *frame = TrapFrame::new_user(image.entry.as_u64(), image.stack_pointer.as_u64());
    frame.set_syscall_number(number);
    thread.store_bypass.exec(frame);
    tell_tracer(&current, frame, old_tid);
    Ok(())
}

/// The calling thread, which its tracer knew as `old_tid`, runs a new
/// program: says so to its tracer, with a signal if that asked for nothing better.
fn tell_tracer(current: &Current, frame: &mut TrapFrame, old_tid: Pid) {
    let thread = current.thread();
    if trace::event(frame, TraceEvent::PTRACE_EVENT_EXEC, old_tid as u64) {
        return;
    }
    if thread.trace().wants_exec_signal() {
        let (pid, uid) = (thread.process().pid(), thread.cred().uid);
        let info = signal::info_from(Signal::SIGTRAP, SI_USER, pid, uid);
        let _ = signal::send_thread(current.task(), info);
    }
}

/// A program loaded and ready to run.
struct Program<'a> {
    image: Image,
    randomized: bool,
    executed: Executed,
    /// Holds while the thread does not have its new credentials yet, if the
    /// file says what they are.
    seal: Option<Seal<'a>>,
    /// The caller may read every file the program comes from.
    readable: bool,
    /// What the thread is called while it runs it.
    comm: Vec<u8>,
}

/// Whether the calling process asked for the same addresses in every
/// program.
fn fixed_addresses() -> bool {
    sched::with_current(|task| {
        task.user()
            .is_some_and(|thread| thread.has_persona(persona::ADDR_NO_RANDOMIZE))
    })
}

/// The file a call names to run.
pub struct Named<'a> {
    /// Where a relative `path` starts, or the file itself if `path` is empty.
    pub dirfd: i32,
    pub path: &'a [u8],
    pub flags: AtFlags,
}

impl Named<'_> {
    pub fn path(path: &[u8]) -> Named<'_> {
        Named {
            dirfd: AT_FDCWD,
            path,
            flags: AtFlags::empty(),
        }
    }

    fn open(&self, caller: &Caller) -> Result<VfsFile, Errno> {
        let file = fs::vfs().open_program(caller, self.dirfd, self.path, self.flags)?;
        file.accessed(1);
        let running = file.path().ok_or(Errno::EACCES)?.run()?;
        Ok(VfsFile { file, running })
    }

    /// Whether the caller may run the file, for `AT_EXECVE_CHECK`.
    pub fn check(&self, caller: &Caller) -> Result<(), Errno> {
        let file = self.open(caller)?;
        file_credentials(current().thread(), caller.cred, &file).map(|_| ())
    }

    fn is_under_descriptor(&self) -> bool {
        self.dirfd != AT_FDCWD && self.path.first() != Some(&b'/')
    }

    /// The path the program learns it was started by. One under a
    /// descriptor goes through `/dev/fd`.
    fn shown(&self) -> Vec<u8> {
        if !self.is_under_descriptor() {
            return self.path.to_vec();
        }
        let mut shown = format!("/dev/fd/{}", self.dirfd).into_bytes();
        if !self.path.is_empty() {
            shown.push(b'/');
            shown.extend_from_slice(self.path);
        }
        shown
    }
}

/// What programs of the other architecture run under.
static TRANSLATOR: SpinLock<Option<Arc<VfsFile>>> = SpinLock::new(None);

/// Has them run under the program in `file` from their next `execve` on, or
/// not at all. `ENOEXEC` if the file is no program of this CPU's.
pub fn set_translator(file: Option<Arc<OpenFile>>) -> Result<(), Errno> {
    let translator = match file {
        Some(file) => {
            let running = file.path().ok_or(Errno::EACCES)?.run()?;
            let file = VfsFile { file, running };
            if !exec::is_for_host(&file)? {
                return Err(Errno::ENOEXEC);
            }
            Some(Arc::new(file))
        }
        None => None,
    };
    let old = core::mem::replace(&mut *TRANSLATOR.lock(), translator);
    drop(old);
    Ok(())
}

/// The file that [`set_translator`] had last.
pub fn translator() -> Option<Arc<OpenFile>> {
    let translator = TRANSLATOR.lock();
    translator.as_ref().map(|own| own.file.clone())
}

/// Loads the program `named` into a new address space, following `#!`
/// interpreters, whose files then say what privileges the program has.
fn load<'a>(
    thread: &'a Thread,
    named: Named,
    mut argv: Strings,
    envp: Strings,
) -> Result<Program<'a>, Errno> {
    let cred = thread.cred();
    let (files, fs_context) = (thread.files(), thread.fs());
    let caller = Caller {
        fs: &fs_context,
        files: &files,
        cred: &cred,
    };
    let namespaces = thread.namespaces();
    let translator = TRANSLATOR.lock().clone();
    let readable = Cell::new(true);
    let open = |named: &Named| -> Result<VfsFile, Errno> {
        let file = named.open(&caller)?;
        readable.set(readable.get() && file.running.access(&cred, Access::READ).is_ok());
        Ok(file)
    };
    // A descriptor that closes on exec is gone when an interpreter looks
    // for the script.
    let unreachable = named.is_under_descriptor() && files.cloexec(named.dirfd)?;
    let started_as = named.shown();
    let mut path = started_as.clone();
    let mut file = open(&named)?;
    let name = match named.path {
        b"" => file.running.name(),
        path => path.to_vec(),
    };
    let comm = name.rsplit(|&byte| byte == b'/').next().unwrap_or(&name);

    for _ in 0..=MAX_INTERPRETERS {
        let executed = file_credentials(thread, &cred, &file);
        let (ids, secure) = match &executed {
            Ok((executed, _)) => (&executed.cred, executed.secure),
            Err(_) => (&*cred, false),
        };
        let names = &ids.user_ns;
        let credentials = Credentials {
            uid: names.shown_uid(ids.uid),
            euid: names.shown_uid(ids.euid),
            gid: names.shown_gid(ids.gid),
            egid: names.shown_gid(ids.egid),
            secure,
        };
        let stack_limit = super::stack_limit(secure);
        let fixed = fixed_addresses() && !secure;
        let randomized = !fixed && RANDOMIZE.load(Ordering::Relaxed) != 0;
        let layout = match fixed {
            true => Layout::fixed(stack_limit),
            false => Layout::new(stack_limit),
        };
        let args = ExecArgs {
            path: &path,
            started_as: &started_as,
            argv: &argv,
            envp: &envp,
            credentials,
            layout,
            stack_limit,
            clocks_apart: !namespaces.time_for_children.is_initial(),
            translator: translator.as_deref().map(|file| file as &dyn ExecFile),
        };
        let mut open_interpreter = |name: &[u8]| -> Result<Box<dyn ExecFile>, Errno> {
            Ok(Box::new(open(&Named::path(name))?))
        };
        match exec::load(&file, &args, &mut open_interpreter)? {
            Loaded::Script(_) if unreachable => return Err(Errno::ENOENT),
            Loaded::Script(script) => {
                let interpreter = &script.interpreter[..];
                match &script.argument {
                    Some(argument) => argv.replace_first(&[interpreter, argument, &path])?,
                    None => argv.replace_first(&[interpreter, &path])?,
                }
                path = script.interpreter;
                file = open(&Named::path(&path))?;
            }
            Loaded::Image(mut image) => {
                image.address_space.image_mut().exe = Some(file.running);
                let (executed, seal) = executed?;
                return Ok(Program {
                    image: *image,
                    randomized,
                    executed,
                    seal,
                    readable: readable.get(),
                    comm: comm.to_vec(),
                });
            }
        }
    }
    Err(Errno::ELOOP)
}

/// The credentials `thread`, which has `cred`, runs the program in `file`
/// with. A mount with `nosuid` gives its programs none of their own. The seal
/// is for a program that gains some, by its file or as root's, and sees to it
/// that the answer holds.
fn file_credentials<'a>(
    thread: &'a Thread,
    cred: &Cred,
    file: &VfsFile,
) -> Result<(Executed, Option<Seal<'a>>), Errno> {
    let mut program = cred::ExecFile {
        no_new_privs: thread.no_new_privs(),
        ..cred::ExecFile::default()
    };
    let location = &*file.running;
    let privileged = location.inode().privileged();
    let mounts = &thread.namespaces().mounts;
    if privileged && may_give_privileges(location, cred, mounts) {
        let meta = location.metadata();
        // Without the group's execute bit, set-group-ID means something else.
        let runs_as_group = S_ISGID | 0o010;
        if cred.user_ns.names(meta.uid, meta.gid) {
            program.setuid = (meta.perm & S_ISUID != 0).then_some(meta.uid);
            program.setgid = (meta.perm & runs_as_group == runs_as_group).then_some(meta.gid);
        }
        let caps = match location.inode().getxattr(FILE_CAPS_XATTR) {
            Ok(data) => Some(FileCaps::of_program(&data)?),
            Err(Errno::ENODATA | Errno::EOPNOTSUPP) => None,
            Err(err) => return Err(err),
        };
        program.caps = caps
            .and_then(|caps| {
                let root = location.shown_id(IdKind::User, caps.root)?;
                Some(FileCaps { root, ..caps })
            })
            .filter(|caps| caps.holds_in(&cred.user_ns));
    }
    let executed = cred.exec(&program)?;
    if !executed.gains {
        return Ok((executed, None));
    }
    let own = thread.process().pid();
    program.shared_fs = shares_fs_with(thread, |process| process.pid() != own);
    let seal = thread.trace().seal();
    program.traced = thread.trace().is_held_by_unprivileged();
    Ok((cred.exec(&program)?, Some(seal)))
}

/// Whether another thread, of any process, shares `thread`'s root and
/// working directory.
pub fn shares_fs(thread: &Thread) -> bool {
    shares_fs_with(thread, |_| true)
}

/// The same for the threads of the processes `which` picks.
fn shares_fs_with(thread: &Thread, which: impl Fn(&Process) -> bool) -> bool {
    let fs = thread.fs();
    let mut shared = false;
    super::for_each(|process| {
        if !which(process) {
            return;
        }
        shared |= process.with_threads(|threads| {
            threads
                .iter()
                .filter_map(|task| task.user())
                .any(|other| !core::ptr::eq(other, thread) && other.uses_fs(&fs))
        });
    });
    shared
}

/// Ends every other thread of `process` and waits until they are gone, so
/// the new image starts with the caller alone. That takes the tracer of one
/// to collect it. Of threads that run programs at once the first goes on; the
/// others fail with `EAGAIN` and end, as does the caller if the process itself
/// ends first.
pub(crate) fn end_other_threads(process: &Arc<Process>, caller: &Arc<Task>) -> Result<(), Errno> {
    let ends = |task: &Arc<Task>| {
        let thread = task.user().expect("a thread has a user side");
        signal::is_to_end(thread)
    };
    let is_first = caller
        .user()
        .is_some_and(|thread| thread.tid() == process.pid);
    // Under the lock, so that no two have each other end, and so that the id
    // of the process names the caller once the first thread is gone.
    let end_others = |threads: &Row<Arc<Task>>| {
        if ends(caller) {
            return Err(Errno::EAGAIN);
        }
        // The newest first, so that none runs on without the one that made it.
        let others = threads.iter().rev();
        for task in others.filter(|task| !Arc::ptr_eq(task, caller)) {
            if !ends(task) {
                signal::end_thread(task);
            }
        }
        if !is_first {
            table::bequeath(process.pid, caller);
        }
        Ok(threads.len() == 1)
    };
    // One that was asked to end may have started another, which ends too.
    let alone = process.thread_exited.wait_until(|| {
        if matches!(process.life(), Life::Exiting(_)) {
            return Some(Err(Errno::EAGAIN));
        }
        match process.with_threads(end_others) {
            Ok(alone) => (alone && !process.has_lingering_threads()).then_some(Ok(())),
            Err(err) => Some(Err(err)),
        }
    });
    if alone.is_err() && !is_first {
        process.with_threads(|_| table::renounce(process.pid, caller));
    }
    alone
}

/// An open file `exec` reads its image from, which nobody writes meanwhile.
struct VfsFile {
    file: Arc<OpenFile>,
    running: Running,
}

impl ExecFile for VfsFile {
    fn size(&self) -> u64 {
        self.running.metadata().size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        let offset = i64::try_from(offset).map_err(|_| Errno::EINVAL)?;
        self.file.pread(buf, offset)
    }

    fn memory_object(&self) -> Option<Arc<dyn MemoryObject>> {
        // Program segments are private mappings; they never store to the file.
        let object = FileObject::new(self.file.clone(), false).ok()?;
        Some(Arc::new(object))
    }
}
