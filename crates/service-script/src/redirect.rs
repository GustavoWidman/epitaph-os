//! Redirects of the shell itself and of the commands it starts.

use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use crate::sys;
use std::ffi::{CString, OsStr, OsString};

pub(super) enum Access {
    Read,
    Write,
    Append,
    ReadWrite,
}

/// A redirect whose words are expanded.
pub(super) enum Redirect {
    Open(RawFd, Access, OsString),
    Here(RawFd, OsString),
    Dup(RawFd, RawFd),
    Close(RawFd),
    /// The words did not expand to a target. Bash finds out only after
    /// it has applied the redirects in front of this one.
    Fail(String),
}

/// Keep the private exec acknowledgement out of both sides of every dup.
pub(super) fn protect(mut writer: OwnedFd, redirects: &[Redirect]) -> io::Result<OwnedFd> {
    while redirects.iter().any(|r| {
        let fd = writer.as_raw_fd();
        match r {
            Redirect::Dup(to, from) => *to == fd || *from == fd,
            Redirect::Open(to, ..) | Redirect::Here(to, _) | Redirect::Close(to) => *to == fd,
            Redirect::Fail(_) => false,
        }
    }) {
        writer = sys::dup_above(writer.as_raw_fd(), writer.as_raw_fd() + 1)?;
    }
    Ok(writer)
}

/// An open file in a directory for temporary files, whose name is gone.
#[cfg(not(target_os = "linux"))]
pub(super) fn unnamed(tmp: &OsStr) -> io::Result<OwnedFd> {
    let (file, name) = make(tmp)?;
    fs::remove_file(name)?;
    Ok(file.into())
}

fn make(tmp: &OsStr) -> io::Result<(File, OsString)> {
    let tmp = [
        tmp,
        OsStr::new("/tmp"),
        OsStr::new("/var/tmp"),
        OsStr::new("/usr/tmp"),
    ]
    .into_iter()
    .find(|dir| super::test(super::Test::Directory, dir) && super::test(super::Test::Write, dir))
    .unwrap_or(OsStr::new("."));
    let path = std::path::Path::new(tmp).join("sh-thd.XXXXXX");
    let mut name = CString::new(path.as_os_str().as_bytes())?.into_bytes_with_nul();
    // SAFETY: mkstemp modifies only the six Xs in this writable C string.
    let fd = sys::owned(unsafe { libc::mkstemp(name.as_mut_ptr().cast()) })?;
    name.pop();
    Ok((File::from(fd), OsString::from_vec(name)))
}

fn temporary(data: &[u8], tmp: &OsStr) -> io::Result<OwnedFd> {
    let (writer, name) = make(tmp)?;
    #[cfg(not(target_os = "linux"))]
    let reader = File::open(&name)?;
    fs::remove_file(name)?;
    writer.set_permissions(Permissions::from_mode(0o600))?;
    sys::write_all(writer.as_raw_fd(), data)?;
    // Reopen read-only at offset zero without looking up a mutable name.
    #[cfg(target_os = "linux")]
    let reader = File::open(format!("/proc/self/fd/{}", writer.as_raw_fd()))?;
    reader.set_permissions(Permissions::from_mode(0o400))?;
    Ok(reader.into())
}

fn document(data: &[u8], tmp: &OsStr) -> io::Result<OwnedFd> {
    if data.is_empty() {
        return File::open("/dev/null").map(Into::into);
    }
    // nixpkgs Bash 5.3 checks HEREDOC_PIPESIZE and the actual pipe
    // capacity before writing synchronously without a concurrent reader.
    if data.len() <= 65536 {
        let (reader, writer) = sys::pipe()?;
        // SAFETY: F_GETPIPE_SZ takes just a live pipe descriptor.
        #[cfg(not(target_os = "linux"))]
        let size = libc::PIPE_BUF as i32;
        #[cfg(target_os = "linux")]
        let size = unsafe { libc::fcntl(writer.as_raw_fd(), libc::F_GETPIPE_SZ) };
        if size >= data.len() as i32 {
            sys::write_all(writer.as_raw_fd(), data)?;
            return Ok(reader);
        }
    }
    temporary(data, tmp)
}

pub(super) fn duplicate(source: RawFd, destination: RawFd) -> io::Result<()> {
    // SAFETY: the command owns its descriptor table and no Rust owner
    // of the destination will run after it is replaced.
    sys::check(unsafe { libc::dup2(source, destination) }).map(drop)
}

fn close(fd: RawFd) {
    // SAFETY: redirects own the descriptors of the script. No Rust owner
    // has this number.
    unsafe { libc::close(fd) };
}

enum Source {
    File(OwnedFd),
    Fd(RawFd),
    Closed,
}

impl Redirect {
    /// The destination and what to put there. Nothing to do is None.
    fn source(&self, tmp: &OsStr) -> io::Result<Option<(RawFd, Source)>> {
        Ok(Some(match self {
            // Bash treats n>&n as a no-op even if n is closed.
            Redirect::Dup(to, from) if to == from => return Ok(None),
            Redirect::Dup(to, from) => (*to, Source::Fd(*from)),
            Redirect::Close(fd) => (*fd, Source::Closed),
            Redirect::Here(to, data) => (*to, Source::File(document(data.as_bytes(), tmp)?)),
            Redirect::Fail(problem) => return Err(io::Error::other(problem.clone())),
            Redirect::Open(to, access, path) => {
                let mut options = OpenOptions::new();
                let options = match access {
                    Access::Read => options.read(true),
                    Access::Write => options.write(true).create(true).truncate(true),
                    Access::Append => options.append(true).create(true),
                    Access::ReadWrite => options.read(true).write(true).create(true),
                };
                let file = options.mode(0o666).open(path).map_err(|error| {
                    io::Error::new(error.kind(), format!("{}: {error}", path.to_string_lossy()))
                })?;
                (*to, Source::File(file.into()))
            }
        }))
    }

    fn apply(&self, tmp: &OsStr) -> io::Result<()> {
        match self.source(tmp)? {
            Some((to, source)) => source.store(to),
            None => Ok(()),
        }
    }
}

impl Source {
    fn store(self, to: RawFd) -> io::Result<()> {
        match self {
            Source::File(file) if file.as_raw_fd() == to => {
                sys::set_cloexec(file.into_raw_fd(), false)
            }
            Source::File(file) => duplicate(file.as_raw_fd(), to),
            Source::Fd(from) => duplicate(from, to)
                .map_err(|error| io::Error::new(error.kind(), format!("{from}: {error}"))),
            Source::Closed => {
                close(to);
                Ok(())
            }
        }
    }
}

pub(super) fn apply(redirects: &[Redirect], tmp: &OsStr) -> io::Result<()> {
    redirects.iter().try_for_each(|r| r.apply(tmp))
}

/// Bash puts copies of replaced descriptors, and descriptors it chooses
/// for the script, at this number or above.
const BASE: RawFd = 10;

/// How to undo redirects of the shell itself, in the order applied.
/// Dropping it makes them permanent.
#[derive(Default)]
pub(super) struct Saved(Vec<(RawFd, Option<OwnedFd>)>);

impl Saved {
    /// A script can see the numbers of its own descriptors, and those
    /// depend on which copies exist. Make the same ones as Bash.
    pub(super) fn apply(&mut self, redirect: &Redirect, tmp: &OsStr) -> io::Result<()> {
        let Some((to, source)) = redirect.source(tmp)? else {
            return Ok(());
        };
        let base = match &source {
            Source::Fd(from) if *from >= BASE => from + 1,
            _ => BASE,
        };
        let copy = if matches!(&source, Source::File(file) if file.as_raw_fd() == to) {
            None
        } else {
            match sys::dup_above(to, base) {
                Ok(copy) => Some(copy),
                Err(e) if e.raw_os_error() == Some(libc::EBADF) => None,
                Err(e) => return Err(e),
            }
        };
        self.0.push((to, copy));
        source.store(to)
    }

    pub(super) fn restore(self) -> io::Result<()> {
        for (fd, copy) in self.0.into_iter().rev() {
            if let Some(copy) = copy {
                duplicate(copy.as_raw_fd(), fd)?;
            } else {
                close(fd);
            }
        }
        Ok(())
    }
}

/// Open the target of `{name}>target` at a number the shell chooses. It
/// stays open even if a later redirect of the same command fails.
pub(super) fn allocate(redirect: &Redirect, tmp: &OsStr) -> io::Result<RawFd> {
    let copy = if let Redirect::Dup(_, from) = redirect {
        // Bash reports this from the call as well as from the redirect.
        sys::dup_above(*from, BASE).inspect_err(|error| {
            let _ = writeln!(io::stderr(), "redirection: {from}: {error}");
        })?
    } else if let Some((_, Source::File(file))) = redirect.source(tmp)? {
        sys::dup_above(file.as_raw_fd(), BASE)?
    } else {
        return Err(io::Error::other("no descriptor to open"));
    };
    sys::set_cloexec(copy.as_raw_fd(), false)?;
    Ok(copy.into_raw_fd())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::unix::fs::FileTypeExt;

    #[test]
    fn here_input_kind_and_bytes() {
        for len in [0, 5, 65537] {
            let bytes = vec![b'x'; len];
            let mut input = File::from(document(&bytes, OsStr::new("/tmp")).unwrap());
            let kind = input.metadata().unwrap().file_type();
            assert_eq!(kind.is_char_device(), len == 0);
            assert_eq!(kind.is_fifo(), len == 5);
            assert_eq!(kind.is_file(), len == 65537);
            let mut actual = Vec::new();
            input.read_to_end(&mut actual).unwrap();
            assert_eq!(actual, bytes);
        }
    }

    #[test]
    fn duplication_captures_the_previous_target() {
        let first = File::open("/dev/null").unwrap();
        let mut second = File::open("/dev/null").unwrap();
        let a = first.as_raw_fd();
        let b = second.as_raw_fd();
        apply(
            &[
                Redirect::Here(a, "hello".into()),
                Redirect::Dup(b, a),
                Redirect::Open(a, Access::Read, "/dev/null".into()),
            ],
            OsStr::new("/tmp"),
        )
        .unwrap();
        let mut result = String::new();
        second.read_to_string(&mut result).unwrap();
        assert_eq!(result, "hello");
        let error = apply(
            &[Redirect::Open(a, Access::Write, "/".into())],
            OsStr::new("/tmp"),
        )
        .unwrap_err();
        assert!(error.to_string().starts_with("/: "));
        let error = apply(&[Redirect::Dup(a, i32::MAX)], OsStr::new("/tmp")).unwrap_err();
        assert!(error.to_string().starts_with("2147483647: "));
    }

    #[test]
    fn undo_restores_each_descriptor_in_reverse() {
        let null = File::open("/dev/null").unwrap();
        // While this one is closed, the files of other tests must not take
        // its number.
        let mut target = File::from(sys::dup_above(null.as_raw_fd(), 200).unwrap());
        let fd = target.as_raw_fd();
        let tmp = OsStr::new("/tmp");
        let mut saved = Saved::default();
        saved.apply(&Redirect::Here(fd, "one".into()), tmp).unwrap();
        saved.apply(&Redirect::Here(fd, "two".into()), tmp).unwrap();
        saved.apply(&Redirect::Close(fd), tmp).unwrap();
        assert!(sys::dup_above(fd, 0).is_err());
        saved.restore().unwrap();
        let mut result = String::new();
        target.read_to_string(&mut result).unwrap();
        assert_eq!(result, "");
        assert!(target.metadata().unwrap().file_type().is_char_device());
    }

    #[test]
    fn chosen_descriptors_leave_the_low_numbers_free() {
        let open = Redirect::Open(0, Access::Read, "/dev/null".into());
        let fd = allocate(&open, OsStr::new("/tmp")).unwrap();
        assert!(fd >= BASE);
        close(fd);
        assert!(allocate(&Redirect::Dup(0, i32::MAX), OsStr::new("/tmp")).is_err());
    }
}
