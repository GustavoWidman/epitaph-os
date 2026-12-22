//! The descriptors exec would close when starting the shell.

use std::io;
use std::os::fd::RawFd;

pub(super) enum Cleanup {
    Above(u32),
    Listed(Vec<RawFd>),
}

impl Cleanup {
    /// # Safety
    /// Only streams and the descriptors placed for this service may
    /// survive. The caller must exit without dropping the other owners.
    pub(super) unsafe fn close(self) -> io::Result<()> {
        match self {
            // SAFETY: all remaining descriptors belong to the manager,
            // and the child will not access their owners again.
            Self::Above(first) => crate::sys::check(unsafe {
                libc::syscall(libc::SYS_close_range, first, u32::MAX, 0u32) as i32
            })
            .map(drop),
            // SAFETY: the caller guarantees exclusive ownership as above.
            Self::Listed(fds) => unsafe { close_on_exec(&fds) },
        }
    }
}

/// Closes everything above the standard streams but `kept`. The manager can
/// have more open than the process may, which could then open nothing.
///
/// # Safety
/// The caller must never use or drop the Rust owners of other descriptors.
pub(super) unsafe fn close_others(mut kept: Vec<RawFd>) -> io::Result<()> {
    kept.retain(|&fd| fd > 2);
    kept.sort_unstable();
    kept.dedup();
    let mut first = 3;
    let ends = kept.iter().map(|&fd| fd as u32).chain([u32::MAX]);
    for end in ends {
        // The last descriptor to close, which is none next to a kept one.
        let last = if end == u32::MAX { end } else { end - 1 };
        if first <= last {
            // SAFETY: the caller gives these up.
            crate::sys::check(unsafe {
                libc::syscall(libc::SYS_close_range, first, last, 0u32) as i32
            })?;
        }
        first = end.saturating_add(1);
    }
    Ok(())
}

/// List them while the manager's /proc is still visible. Setup uses
/// temporary descriptors and can replace entries with passed sockets,
/// so check the flags only after placement.
pub(super) fn inherited() -> io::Result<Vec<RawFd>> {
    std::fs::read_dir("/proc/self/fd")?
        .map(|entry| {
            entry?
                .file_name()
                .to_string_lossy()
                .parse()
                .map_err(io::Error::other)
        })
        .collect()
}

/// # Safety
/// The caller owns the descriptor table exclusively and must never use
/// or drop the Rust owners of the descriptors closed here.
pub(super) unsafe fn close_on_exec(fds: &[RawFd]) -> io::Result<()> {
    for &fd in fds {
        // SAFETY: F_GETFD takes only a descriptor number.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags < 0 {
            let error = io::Error::last_os_error();
            // The directory itself and setup handles have gone away.
            if error.raw_os_error() == Some(libc::EBADF) {
                continue;
            }
            return Err(error);
        }
        if flags & libc::FD_CLOEXEC != 0 {
            // SAFETY: the caller relinquishes these descriptors. As on
            // exec, ignore errors flushing a file at close.
            unsafe { libc::close(fd) };
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::os::fd::{AsRawFd, IntoRawFd};

    #[test]
    fn closes_only_descriptors_still_marked_at_exec() {
        let passed = File::open("/dev/null").unwrap();
        let private = File::open("/dev/null").unwrap().into_raw_fd();
        let fds = [passed.as_raw_fd(), private];
        // SAFETY: F_SETFD takes an integer, and private has no Rust owner.
        unsafe {
            assert_eq!(libc::fcntl(fds[0], libc::F_SETFD, 0), 0);
            close_on_exec(&fds).unwrap();
            assert_eq!(libc::fcntl(private, libc::F_GETFD), -1);
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EBADF));
            assert_eq!(libc::fcntl(fds[0], libc::F_GETFD), 0);
        }
    }
}
