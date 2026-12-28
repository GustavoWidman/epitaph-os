//! The system calls that make and enter namespaces, and those that mount by
//! descriptor.

use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

use crate::sys::{c_string, check, owned};

/// What `mount_setattr` can do to a mount.
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct Attributes {
    pub set: u64,
    pub clear: u64,
    pub propagation: u64,
    pub user_namespace: u64,
}

pub const ATTR_RDONLY: u64 = 1;
pub const ATTR_NOSUID: u64 = 2;
pub const ATTR_NOEXEC: u64 = 8;

/// Whether this kernel, or whoever confined this process, has no namespaces
/// for it: the settings that only take things away then do less.
pub fn is_unavailable(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EPERM | libc::EACCES | libc::ENOSYS | libc::EOPNOTSUPP | libc::EINVAL)
    )
}

pub fn unshare(kinds: i32) -> io::Result<()> {
    // SAFETY: no pointers.
    check(unsafe { libc::unshare(kinds) }).map(drop)
}

/// Enters the namespace that `file` is, which must be of `kind`.
pub fn enter(file: &impl AsRawFd, kind: i32) -> io::Result<()> {
    // SAFETY: no pointers.
    check(unsafe { libc::setns(file.as_raw_fd(), kind) }).map(drop)
}

/// The namespace of this process that `/proc/self/ns` calls `name`.
pub fn own(name: &str) -> io::Result<File> {
    File::open(format!("/proc/self/ns/{name}"))
}

/// A new namespace of `kind`, named `name` in `/proc/self/ns`, which this
/// process does not stay in. `prepare` runs inside.
pub fn make(
    kind: i32,
    name: &str,
    prepare: impl FnOnce() -> io::Result<()>,
) -> io::Result<OwnedFd> {
    let home = own(name)?;
    unshare(kind)?;
    let made = prepare().and_then(|()| own(name));
    enter(&home, kind)?;
    made.map(OwnedFd::from)
}

/// Runs `work` in the namespace `file` is.
pub fn within<T>(file: &OwnedFd, kind: i32, name: &str, work: impl FnOnce() -> T) -> io::Result<T> {
    let home = own(name)?;
    enter(file, kind)?;
    let result = work();
    enter(&home, kind)?;
    Ok(result)
}

/// A filesystem of type `kind` that is mounted nowhere yet.
pub fn filesystem(kind: &str, flags: u64, options: &str) -> io::Result<OwnedFd> {
    const FSOPEN_CLOEXEC: u32 = 1;
    const FSMOUNT_CLOEXEC: u32 = 1;
    const SET_FLAG: u32 = 0;
    const SET_STRING: u32 = 1;
    const CREATE: u32 = 6;
    let name = c_string(kind);
    // SAFETY: `name` outlives the call.
    let setup =
        descriptor(unsafe { libc::syscall(libc::SYS_fsopen, name.as_ptr(), FSOPEN_CLOEXEC) })?;
    let configure = |command: u32, key: Option<&str>, value: Option<&str>| {
        let (key, value) = (key.map(c_string), value.map(c_string));
        let pointer = |text: &Option<std::ffi::CString>| {
            text.as_ref().map_or(std::ptr::null(), |text| text.as_ptr())
        };
        // SAFETY: both strings outlive the call, or are null.
        let result = unsafe {
            libc::syscall(
                libc::SYS_fsconfig,
                setup.as_raw_fd(),
                command,
                pointer(&key),
                pointer(&value),
                0,
            )
        };
        check(result as i32)
    };
    for option in options.split(',').filter(|option| !option.is_empty()) {
        match option.split_once('=') {
            Some((key, value)) => configure(SET_STRING, Some(key), Some(value))?,
            None => configure(SET_FLAG, Some(option), None)?,
        };
    }
    configure(CREATE, None, None)?;
    let attributes = flags & (ATTR_RDONLY | ATTR_NOSUID | 4 | ATTR_NOEXEC);
    // SAFETY: no pointers.
    descriptor(unsafe {
        libc::syscall(
            libc::SYS_fsmount,
            setup.as_raw_fd(),
            FSMOUNT_CLOEXEC,
            attributes,
        )
    })
}

/// A copy of the mount at `path`, with those below it. An automount stays as
/// it is.
pub fn copy(path: &str) -> io::Result<OwnedFd> {
    const CLONE: libc::c_uint = 1;
    const RECURSIVE: libc::c_uint = 0x8000;
    const CLOEXEC: libc::c_uint = libc::O_CLOEXEC as libc::c_uint;
    let path = c_string(path);
    // SAFETY: `path` outlives the call.
    descriptor(unsafe {
        libc::syscall(
            libc::SYS_open_tree,
            libc::AT_FDCWD,
            path.as_ptr(),
            CLONE | RECURSIVE | CLOEXEC | libc::AT_NO_AUTOMOUNT as libc::c_uint,
        )
    })
}

/// Goes to `path` as a program does, so that an automount there mounts what it
/// stands for. Where that call is not to be had nothing is mounted.
pub fn visit(path: &str) -> io::Result<()> {
    let path = c_string(path);
    // SAFETY: `path` outlives the call.
    let found = descriptor(unsafe {
        libc::syscall(
            libc::SYS_open_tree,
            libc::AT_FDCWD,
            path.as_ptr(),
            libc::O_CLOEXEC | libc::AT_SYMLINK_NOFOLLOW,
        )
    });
    match found.map_err(|error| (error.raw_os_error(), error)) {
        Err((Some(libc::EPERM | libc::ENOSYS | libc::EOPNOTSUPP), _)) | Ok(_) => Ok(()),
        Err((_, error)) => Err(error),
    }
}

/// Puts a mount that is nowhere yet at `path`.
pub fn attach(mount: &OwnedFd, path: &str) -> io::Result<()> {
    const FROM_DESCRIPTOR: u32 = 4;
    let path = c_string(path);
    // SAFETY: the strings outlive the call.
    let result = unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            mount.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_FDCWD,
            path.as_ptr(),
            FROM_DESCRIPTOR,
        )
    };
    check(result as i32).map(drop)
}

/// Changes the mount at `path`. `EINVAL` if there is none. That of an
/// automount is no visit: a service would wait for every one of the machine.
pub fn change(path: &str, attributes: Attributes) -> io::Result<()> {
    let path = c_string(path);
    // SAFETY: the structure is the kernel's and outlives the call, as the
    // path does.
    let result = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            libc::AT_FDCWD,
            path.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT,
            &raw const attributes,
            size_of::<Attributes>(),
        )
    };
    check(result as i32).map(drop)
}

/// Whether a mount is at `path`, in a namespace that shares none of its
/// mounts with another: what is asked of the mount is what it is already.
pub fn is_mount(path: &str) -> bool {
    let nothing_new = Attributes {
        propagation: libc::MS_SLAVE,
        ..Attributes::default()
    };
    change(path, nothing_new).is_ok()
}

pub fn pivot_root(new: &str, old: &str) -> io::Result<()> {
    let (new, old) = (c_string(new), c_string(old));
    // SAFETY: the strings outlive the call.
    let result = unsafe { libc::syscall(libc::SYS_pivot_root, new.as_ptr(), old.as_ptr()) };
    check(result as i32).map(drop)
}

fn descriptor(result: libc::c_long) -> io::Result<OwnedFd> {
    owned(result as RawFd)
}
