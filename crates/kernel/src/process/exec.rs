use alloc::{boxed::Box, sync::Arc, vec::Vec};

use abi::{Errno, OpenFlags, AT_FDCWD};
use vfs::{Access, Caller, FileType, OpenFile};

use super::{current, Mm};
use crate::{
    arch::{CurrentArch, TrapFrame, User, UserFrame},
    exec::{self, Credentials, ExecArgs, ExecFile, Loaded},
    fs,
};

/// How many `#!` interpreters one `execve` follows, as Linux allows.
const MAX_INTERPRETERS: usize = 4;

/// Replaces the calling process's image with the program at `path`, and
/// points `frame` at its entry. Resolves `#!` scripts. On failure the old
/// image is untouched.
pub fn execve(
    path: &[u8],
    mut argv: Vec<Vec<u8>>,
    envp: Vec<Vec<u8>>,
    frame: &mut TrapFrame,
) -> Result<(), Errno> {
    let current = current();
    let thread = current.thread();
    let process = thread.process();
    let cred = process.cred();
    let (files, fs_context) = (thread.files(), thread.fs());
    let caller = Caller {
        fs: &fs_context,
        files: &files,
        cred: &cred,
    };
    let credentials = Credentials {
        uid: cred.uid,
        euid: cred.euid,
        gid: cred.gid,
        egid: cred.egid,
    };
    let envp: Vec<&[u8]> = envp.iter().map(Vec::as_slice).collect();
    let mut path = path.to_vec();

    for _ in 0..=MAX_INTERPRETERS {
        let file = open_executable(&caller, &path)?;
        let argv_slices: Vec<&[u8]> = argv.iter().map(Vec::as_slice).collect();
        let args = ExecArgs {
            path: &path,
            argv: &argv_slices,
            envp: &envp,
            credentials,
        };
        let mut open_interpreter = |name: &[u8]| -> Result<Box<dyn ExecFile>, Errno> {
            Ok(Box::new(open_executable(&caller, name)?))
        };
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
            Loaded::Image(image) => {
                let mm = Mm::new(image.address_space);
                mm.activate();
                let old = thread.resources.lock().mm.replace(mm);
                drop(old);
                *process.personality.lock() = image.personality;
                files.close_on_exec();
                thread.signal_handlers().reset_caught();
                let mut signals = thread.signals();
                signals.altstack.ss_flags = super::SS_DISABLE;
                thread.set_signals(signals);
                thread.set_clear_child_tid(0);
                thread.set_robust_list(0);
                let fresh = CurrentArch::new_user_context();
                unsafe { CurrentArch::restore_user_context(&fresh) };
                *frame = TrapFrame::new_user(image.entry.as_u64(), image.stack_pointer.as_u64());
                return Ok(());
            }
        }
    }
    Err(Errno::ELOOP)
}

/// Opens a regular file the caller may execute.
fn open_executable(caller: &Caller, path: &[u8]) -> Result<VfsFile, Errno> {
    let file = fs::vfs().open(caller, AT_FDCWD, path, OpenFlags::O_RDONLY, 0)?;
    let location = file.path().ok_or(Errno::EACCES)?;
    if location.file_type() != FileType::Regular {
        return Err(Errno::EACCES);
    }
    location.access(caller.cred, Access::EXEC)?;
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
}
