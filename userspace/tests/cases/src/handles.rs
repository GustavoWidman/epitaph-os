//! File handles, for the tests of the filesystems that give them.

use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd};

use super::raw::{at, call, text, Sys, CWD, EOVERFLOW};

const O_RDONLY: u64 = 0;

/// `struct file_handle` with as much room as it can need.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Handle {
    pub len: u32,
    pub kind: i32,
    pub bytes: [u8; 128],
}

impl std::fmt::Debug for Handle {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let bytes = &self.bytes[..self.len as usize];
        write!(f, "handle {:#x} {bytes:02x?}", self.kind)
    }
}

impl Handle {
    pub fn with_room(len: u32) -> Handle {
        Handle {
            len,
            kind: 0,
            bytes: [0; 128],
        }
    }

    /// The handle of the file at `path`, for which the kernel is first asked
    /// how long it is, and the id of its mount.
    pub fn of(path: &str, flags: u64) -> Result<(Handle, i32), i32> {
        Handle::of_at(CWD, path, flags)
    }

    /// The same for a `path` that starts at the descriptor `dir`.
    pub fn of_at(dir: u64, path: &str, flags: u64) -> Result<(Handle, i32), i32> {
        let path = text(path);
        let mut handle = Handle::with_room(0);
        let mut mount = 0i32;
        let mut ask = |handle: &mut Handle| {
            let args = [
                dir,
                at(&path),
                (&raw mut *handle) as u64,
                (&raw mut mount) as u64,
                flags,
            ];
            call(Sys::name_to_handle_at, args)
        };
        match ask(&mut handle) {
            Err(EOVERFLOW) => ask(&mut handle)?,
            other => other?,
        };
        Ok((handle, mount))
    }

    /// Opens the file in the mount that `on` is in.
    pub fn open(&self, on: &File) -> Result<File, i32> {
        self.open_at(on.as_raw_fd() as u64)
    }

    pub fn open_at(&self, on: u64) -> Result<File, i32> {
        self.open_with(on, O_RDONLY)
    }

    pub fn open_with(&self, on: u64, flags: u64) -> Result<File, i32> {
        let args = [on, (&raw const *self) as u64, flags];
        let fd = call(Sys::open_by_handle_at, args)?;
        // SAFETY: a new descriptor.
        Ok(unsafe { File::from_raw_fd(fd as i32) })
    }
}

/// The path the kernel gives `file`.
pub fn path_of(file: &File) -> String {
    std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
        .map(|path| path.to_string_lossy().into_owned())
        .unwrap_or_else(|err| err.to_string())
}
