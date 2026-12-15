use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::{cell::Cell, sync::atomic::Ordering};

use abi::{AtFlags, Errno, Signal, AT_FDCWD};
use cred::{Cred, Executed, FileCaps, UserNs, FILE_CAPS_XATTR};
use vfs::{Access, Caller, OpenFile, S_ISGID, S_ISUID};

use super::{
    current,
    signal::{self, SI_KERNEL},
    Mm, Process, Thread,
};
use crate::{
    arch::{CurrentArch, TrapFrame, User, UserFrame},
    exec::{self, Credentials, ExecArgs, ExecFile, Image, Loaded},
    fs, futex,
    mm::user::{layout::Layout, FileObject, MemoryObject},
    sched::{self, Task},
    syscall::mount::may_give_privileges,
};

/// How many `#!` interpreters one `execve` follows, as Linux allows.
const MAX_INTERPRETERS: usize = 4;

/// Replaces the calling process's image with the program at `path`, and
/// points `frame` at its entry. Resolves `#!` scripts. A set-user-ID or
/// set-group-ID program, and one with file capabilities, starts with the
/// credentials they give. On failure the old image is untouched.
pub fn execve(
    path: &[u8],
    argv: Vec<Vec<u8>>,
    envp: Vec<Vec<u8>>,
    frame: &mut TrapFrame,
) -> Result<(), Errno> {
    current().thread().check_exec_limit()?;
    let confined = current().thread().no_new_privs();
    let Program {
        image,
        executed: Executed { cred, secure },
        readable,
    } = load(path, argv, envp)?;
    let current = current();
    let thread = current.thread();
    let process = thread.process();
    end_other_threads(process, current.task());
    if thread.tid() != process.pid() {
        process.inherit_pid(thread);
    }

    process.delete_timers();

    let old = thread.cred();
    let gained = old.changes_identity(&cred);
    // Another thread may have spread its filter to this one, and
    // `no_new_privs` with it, after the program's privileges were worked
    // out. It must not run with both, and the process is past going on.
    if gained && !confined && thread.no_new_privs() {
        let _ = signal::send_process(process, signal::info(Signal::SIGKILL, SI_KERNEL));
        return Err(Errno::EPERM);
    }
    let dumpable = readable && !gained && old.euid == old.uid && old.egid == old.gid;
    process
        .controls
        .undumpable
        .store(!dumpable, Ordering::Relaxed);
    if gained || secure {
        process.controls.death_signal.store(0, Ordering::Relaxed);
        process.controls.persona.store(0, Ordering::Relaxed);
        // Whoever came to share the filesystem context since the check
        // must not move the program's root or working directory.
        let mut resources = thread.resources.lock();
        resources.fs = resources.fs.as_ref().map(|fs| Arc::new(fs.fork()));
    }
    *process.program_ns.lock() = if readable {
        cred.user_ns.clone()
    } else {
        UserNs::INITIAL
    };
    thread.set_cred(cred);
    if secure {
        process.cap_stack_limit();
    }
    let namespaces = thread.namespaces();
    if namespaces.changes_time() {
        thread.set_places(thread.fs(), namespaces.with_new_time());
    }

    let robust_list = thread.robust_list.swap(0, Ordering::Relaxed);
    if robust_list != 0 {
        futex::leave_robust(&thread.mm(), thread.shown_tid() as u32, robust_list);
    }
    let mm = Mm::new(image.address_space);
    mm.activate();
    let (old, files) = {
        let mut resources = thread.resources.lock();
        let old = resources.mm.replace(mm);
        let files = resources
            .files
            .as_mut()
            .expect("a running thread has files");
        if Arc::strong_count(files) > 1 {
            *files = Arc::new(files.fork());
        }
        (old, files.clone())
    };
    if let Some(old) = old {
        process.leave_memory(&old);
    }
    files.close_on_exec();
    *process.personality.lock() = image.personality;
    {
        let mut handlers = process.signal_handlers.lock();
        if Arc::strong_count(&handlers) > 1 {
            *handlers = handlers.copy();
        }
        handlers.reset_caught();
    }
    thread.with_signals(|signals| signals.altstack = super::NO_ALTSTACK);
    thread.set_clear_child_tid(0);
    thread.finish_vfork();
    thread.set_comm(path.rsplit(|&byte| byte == b'/').next().unwrap_or(path));
    let fresh = CurrentArch::new_user_context();
    unsafe { CurrentArch::restore_user_context(&fresh) };
    *frame = TrapFrame::new_user(image.entry.as_u64(), image.stack_pointer.as_u64());
    Ok(())
}

/// A program loaded and ready to run.
struct Program {
    image: Image,
    executed: Executed,
    /// The caller may read every file the program comes from.
    readable: bool,
}

/// Whether the calling process asked for the same addresses in every
/// program.
fn fixed_addresses() -> bool {
    sched::with_current(|task| {
        let controls = task.user().map(|thread| &thread.process().controls);
        controls.is_some_and(|controls| {
            controls.persona.load(Ordering::Relaxed) & super::ADDR_NO_RANDOMIZE != 0
        })
    })
}

/// Loads the program at `path` into a new address space, following `#!`
/// interpreters, whose files then say what privileges the program has.
fn load(path: &[u8], mut argv: Vec<Vec<u8>>, envp: Vec<Vec<u8>>) -> Result<Program, Errno> {
    let current = current();
    let thread = current.thread();
    let cred = thread.cred();
    let (files, fs_context) = (thread.files(), thread.fs());
    let caller = Caller {
        fs: &fs_context,
        files: &files,
        cred: &cred,
    };
    let namespaces = thread.namespaces();
    let readable = Cell::new(true);
    let open = |path: &[u8]| -> Result<VfsFile, Errno> {
        let file = open_executable(&caller, path)?;
        let location = file.0.path().ok_or(Errno::EACCES)?;
        readable.set(readable.get() && location.access(&cred, Access::READ).is_ok());
        Ok(file)
    };
    let envp: Vec<&[u8]> = envp.iter().map(Vec::as_slice).collect();
    let mut path = path.to_vec();

    for _ in 0..=MAX_INTERPRETERS {
        let file = open(&path)?;
        let executed = file_credentials(thread, &cred, &file);
        let (ids, secure) = match &executed {
            Ok(executed) => (&executed.cred, executed.secure),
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
        let layout = match fixed_addresses() && !secure {
            true => Layout::fixed(stack_limit),
            false => Layout::new(stack_limit),
        };
        let argv_slices: Vec<&[u8]> = argv.iter().map(Vec::as_slice).collect();
        let args = ExecArgs {
            path: &path,
            argv: &argv_slices,
            envp: &envp,
            credentials,
            layout,
            stack_limit,
            clocks_apart: !namespaces.time_for_children.is_initial(),
        };
        let mut open_interpreter =
            |name: &[u8]| -> Result<Box<dyn ExecFile>, Errno> { Ok(Box::new(open(name)?)) };
        match exec::load(&file, &args, &mut open_interpreter)? {
            Loaded::Script(script) => {
                let mut script_argv = Vec::with_capacity(argv.len() + 2);
                script_argv.push(script.interpreter.clone());
                script_argv.extend(script.argument);
                script_argv.push(path);
                script_argv.extend(argv.into_iter().skip(1));
                argv = script_argv;
                path = script.interpreter;
            }
            Loaded::Image(mut image) => {
                image.address_space.image_mut().exe = file.0.path().cloned();
                return Ok(Program {
                    image: *image,
                    executed: executed?,
                    readable: readable.get(),
                });
            }
        }
    }
    Err(Errno::ELOOP)
}

/// The credentials `thread`, which has `cred`, runs the program in `file`
/// with. A mount with `nosuid` gives its programs none of their own.
fn file_credentials(thread: &Thread, cred: &Cred, file: &VfsFile) -> Result<Executed, Errno> {
    let mut program = cred::ExecFile {
        no_new_privs: thread.no_new_privs(),
        ..cred::ExecFile::default()
    };
    let location = file.0.path().ok_or(Errno::EACCES)?;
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
        program.caps = location
            .inode()
            .getxattr(FILE_CAPS_XATTR)
            .ok()
            .and_then(|data| FileCaps::parse(&data))
            .filter(|caps| caps.holds_in(&cred.user_ns));
        let own = thread.process().pid();
        program.shared_fs = shares_fs_with(thread, |process| process.pid() != own);
    }
    cred.exec(&program)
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
/// the new image starts with the caller alone.
fn end_other_threads(process: &Arc<Process>, caller: &Arc<Task>) {
    if process.with_threads(|threads| threads.len()) == 1 {
        return;
    }
    process.with_threads(|threads| {
        for task in threads.iter().filter(|task| !Arc::ptr_eq(task, caller)) {
            if let Some(thread) = task.user() {
                thread.exit_requested.store(true, Ordering::Release);
            }
        }
    });
    signal::wake_others(process, caller);
    process
        .thread_exited
        .wait_until(|| (process.with_threads(|threads| threads.len()) == 1).then_some(()));
}

/// Opens a regular file the caller may execute.
fn open_executable(caller: &Caller, path: &[u8]) -> Result<VfsFile, Errno> {
    let file = fs::vfs().open_program(caller, AT_FDCWD, path, AtFlags::empty())?;
    file.accessed(1);
    Ok(VfsFile(file))
}

/// An open file `exec` reads its image from.
struct VfsFile(Arc<OpenFile>);

impl ExecFile for VfsFile {
    fn size(&self) -> u64 {
        self.0.path().map_or(0, |path| path.metadata().size)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        let offset = i64::try_from(offset).map_err(|_| Errno::EINVAL)?;
        self.0.pread(buf, offset)
    }

    fn memory_object(&self) -> Option<Arc<dyn MemoryObject>> {
        // Program segments are private mappings; they never store to the file.
        let object = FileObject::new(self.0.clone())?;
        Some(Arc::new(object))
    }
}
