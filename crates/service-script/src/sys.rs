//! Unix process and descriptor operations shared with the service manager.
use std::ffi::{CString, OsStr};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use unit::manager::Pid;
use unit::value::Exit;

/// Turns the `-1` of a failed call into the error it set.
pub fn check(result: libc::c_int) -> io::Result<libc::c_int> {
    match result {
        -1 => Err(io::Error::last_os_error()),
        result => Ok(result),
    }
}

/// Takes the descriptor a call returned.
pub fn owned(result: libc::c_int) -> io::Result<OwnedFd> {
    // SAFETY: a descriptor the kernel has just returned has no other owner.
    check(result).map(|fd| unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Makes a call again for as long as a signal interrupts it.
pub fn retry<T>(mut call: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        match call() {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

/// `text` for the kernel; what follows a NUL in it is lost.
pub fn c_string(text: &str) -> CString {
    native_string(text)
}

pub(crate) fn native_string(text: impl AsRef<OsStr>) -> CString {
    let text = text.as_ref().as_bytes();
    let end = text.iter().position(|b| *b == 0).unwrap_or(text.len());
    CString::new(&text[..end]).expect("no NUL before its first")
}

/// Wait only for the command the service child just started.
pub fn wait_child(pid: Pid) -> io::Result<Exit> {
    let mut status = 0;
    // SAFETY: the status word is writable for the duration of waitpid.
    retry(|| check(unsafe { libc::waitpid(pid, &mut status, 0) }))?;
    Ok(exit_of(status))
}

/// Reap a child if it has already ended. Returns whether it had.
pub fn reap(pid: Pid) -> bool {
    // SAFETY: a null status pointer asks for no status.
    unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) != 0 }
}

pub fn exit_of(status: i32) -> Exit {
    match libc::WIFSIGNALED(status) {
        true => Exit::Signal {
            signal: libc::WTERMSIG(status),
            core: libc::WCOREDUMP(status),
        },
        false => Exit::Status(libc::WEXITSTATUS(status)),
    }
}

pub fn kill(pid: Pid, signal: i32) -> io::Result<()> {
    // SAFETY: no pointers.
    check(unsafe { libc::kill(pid, signal) }).map(drop)
}

/// The user and group that decide access to files.
pub fn effective_ids() -> (u32, u32) {
    // SAFETY: neither call takes arguments, and neither can fail.
    unsafe { (libc::geteuid(), libc::getegid()) }
}

pub fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut pair = [-1; 2];
    // SAFETY: the kernel writes two fresh descriptors into pair.
    unsafe {
        #[cfg(target_os = "linux")]
        check(libc::pipe2(pair.as_mut_ptr(), libc::O_CLOEXEC))?;
        #[cfg(not(target_os = "linux"))]
        check(libc::pipe(pair.as_mut_ptr()))?;
        let fds = (OwnedFd::from_raw_fd(pair[0]), OwnedFd::from_raw_fd(pair[1]));
        #[cfg(not(target_os = "linux"))]
        for fd in pair {
            set_cloexec(fd, true)?;
        }
        // A script can close its standard descriptors. A pipe must not
        // take their place.
        let private = |fd: OwnedFd| match fd.as_raw_fd() {
            0..=2 => dup_above(fd.as_raw_fd(), 3),
            _ => Ok(fd),
        };
        Ok((private(fds.0)?, private(fds.1)?))
    }
}

/// A file without a name that has these contents, to read from the start.
pub(crate) fn memory_file(contents: &[u8]) -> io::Result<OwnedFd> {
    #[cfg(target_os = "linux")]
    let file = {
        // Kernels before 6.3 do not know the flag to refuse execution, and
        // the others can insist on it.
        // SAFETY: the name is a NUL-terminated string.
        let make = |flags| {
            owned(unsafe { libc::memfd_create(c"value".as_ptr(), libc::MFD_CLOEXEC | flags) })
        };
        make(libc::MFD_NOEXEC_SEAL).or_else(|_| make(0))?
    };
    #[cfg(not(target_os = "linux"))]
    let file = crate::redirect::unnamed(OsStr::new("/tmp"))?;
    write_all(file.as_raw_fd(), contents)?;
    // SAFETY: the call takes no pointers.
    match unsafe { libc::lseek(file.as_raw_fd(), 0, libc::SEEK_SET) } {
        0 => Ok(file),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Writes all of `text` to a descriptor, or as much as it takes.
pub fn write_all(fd: RawFd, mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        let written = crate::signal::retry(|| {
            // SAFETY: the pointer and length are those of `bytes`.
            let count = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
            usize::try_from(count).map_err(|_| io::Error::last_os_error())
        })?;
        bytes = &bytes[written..];
    }
    Ok(())
}

/// Sets or clears `FD_CLOEXEC` on an open descriptor.
pub fn set_cloexec(fd: RawFd, on: bool) -> io::Result<()> {
    let flags = if on { libc::FD_CLOEXEC } else { 0 };
    // SAFETY: `F_SETFD` takes only an integer flag.
    check(unsafe { libc::fcntl(fd, libc::F_SETFD, flags) }).map(drop)
}

/// Duplicates `fd` to the lowest free number at or above `min`, with `FD_CLOEXEC`.
pub fn dup_above(fd: RawFd, min: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: `F_DUPFD_CLOEXEC` takes only a minimum descriptor number.
    owned(unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, min) })
}

/// Moves `fd` to the highest free number below 64, out of the way of the
/// numbers a script uses, and lets programs inherit it.
pub fn dup_highest(fd: OwnedFd) -> io::Result<OwnedFd> {
    // SAFETY: `F_GETFD` takes no argument.
    let free = |n: &RawFd| check(unsafe { libc::fcntl(*n, libc::F_GETFD) }).is_err();
    let Some(high) = (4..table_size()?.min(64)).rev().find(free) else {
        set_cloexec(fd.as_raw_fd(), false)?;
        return Ok(fd);
    };
    // SAFETY: nothing owns the number, which is free.
    owned(unsafe { libc::dup2(fd.as_raw_fd(), high) })
}

fn table_size() -> io::Result<RawFd> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: the kernel writes the limit into the structure.
    check(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) })?;
    Ok(RawFd::try_from(limit.rlim_cur).unwrap_or(RawFd::MAX))
}

/// Replaces this process image with `program`. Returns only on error.
pub fn execve(
    program: &str,
    arguments: &[impl AsRef<OsStr>],
    environment: &[impl AsRef<OsStr>],
) -> io::Error {
    let pointers = |strings: &[CString]| -> Vec<*const libc::c_char> {
        strings
            .iter()
            .map(|string| string.as_ptr())
            .chain([std::ptr::null()])
            .collect()
    };
    let path = c_string(program);
    let arguments: Vec<CString> = arguments.iter().map(native_string).collect();
    let environment: Vec<CString> = environment.iter().map(native_string).collect();
    // SAFETY: `path`, `arguments`, `environment`, and both null-terminated
    // pointer arrays outlive the `execve` call.
    unsafe {
        libc::execve(
            path.as_ptr(),
            pointers(&arguments).as_ptr(),
            pointers(&environment).as_ptr(),
        );
    }
    io::Error::last_os_error()
}

/// Terminates this process immediately without running exit handlers.
pub fn exit(status: i32) -> ! {
    // SAFETY: `_exit` terminates the current process with `status`.
    unsafe { libc::_exit(status) }
}
