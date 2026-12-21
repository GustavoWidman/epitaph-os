//! Temporary shell redirects and permanent command redirects.

use std::fs::{self, File, OpenOptions, Permissions};
use std::io;
use std::os::fd::{AsRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use super::Redirect;
use crate::sys;
use std::ffi::{CString, OsStr};

/// Keep the private exec acknowledgement out of both sides of every dup.
pub(super) fn protect(mut writer: OwnedFd, redirects: &[Redirect]) -> io::Result<OwnedFd> {
    while redirects.iter().any(|r| {
        let fd = writer.as_raw_fd();
        match r {
            Redirect::Dup(to, from) => *to == fd || *from == fd,
            Redirect::Read(to, _)
            | Redirect::Write(to, _)
            | Redirect::Append(to, _)
            | Redirect::Here(to, _) => *to == fd,
        }
    }) {
        writer = sys::dup_above(writer.as_raw_fd(), writer.as_raw_fd() + 1)?;
    }
    Ok(writer)
}

fn temporary(data: &[u8], tmp: &OsStr) -> io::Result<OwnedFd> {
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
    let writer = File::from(fd);
    #[cfg(not(target_os = "linux"))]
    let reader = File::open(std::ffi::OsStr::from_bytes(&name[..name.len() - 1]))?;
    fs::remove_file(std::ffi::OsStr::from_bytes(&name[..name.len() - 1]))?;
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

/// Preserve destinations until every redirect of a conditional exec has
/// succeeded. Protected copies must never become sources of later dups.
pub(super) fn try_exec(redirects: &[Redirect], tmp: &OsStr) -> io::Result<()> {
    save(redirects, tmp).map(drop)
}

pub(super) struct Saved(Vec<(RawFd, Option<OwnedFd>)>);

pub(super) fn save(redirects: &[Redirect], tmp: &OsStr) -> io::Result<Saved> {
    let mut saved = Vec::new();
    for r in redirects {
        let fd = match r {
            Redirect::Read(fd, _)
            | Redirect::Write(fd, _)
            | Redirect::Append(fd, _)
            | Redirect::Here(fd, _)
            | Redirect::Dup(fd, _) => *fd,
        };
        if saved.iter().any(|(other, _)| *other == fd) {
            continue;
        }
        let copy = match sys::dup_above(fd, 10) {
            Ok(copy) => Some(protect(copy, redirects)?),
            Err(e) if e.raw_os_error() == Some(libc::EBADF) => None,
            Err(e) => return Err(e),
        };
        saved.push((fd, copy));
    }
    let saved = Saved(saved);
    if let Err(error) = apply(redirects, tmp) {
        saved.restore()?;
        return Err(error);
    }
    Ok(saved)
}

impl Saved {
    pub(super) fn restore(self) -> io::Result<()> {
        for (fd, copy) in self.0 {
            if let Some(copy) = copy {
                duplicate(copy.as_raw_fd(), fd)?;
            } else {
                // SAFETY: this descriptor was closed before redirection.
                unsafe { libc::close(fd) };
            }
        }
        Ok(())
    }
}

pub(super) fn apply(redirects: &[Redirect], tmp: &OsStr) -> io::Result<()> {
    for redirect in redirects {
        apply_one(redirect, tmp).map_err(|error| {
            let target = match redirect {
                Redirect::Read(_, path) | Redirect::Write(_, path) | Redirect::Append(_, path) => {
                    path.to_string_lossy().into_owned()
                }
                Redirect::Dup(to, from) => format!("{to}>&{from}"),
                Redirect::Here(fd, _) => format!("here-document on fd {fd}"),
            };
            io::Error::new(error.kind(), format!("{target}: {error}"))
        })?;
    }
    Ok(())
}

fn apply_one(redirect: &Redirect, tmp: &OsStr) -> io::Result<()> {
    let (destination, source): (_, OwnedFd) = match redirect {
        Redirect::Dup(to, from) => {
            // Bash treats n>&n as a no-op even if n is closed.
            return if to == from {
                Ok(())
            } else {
                duplicate(*from, *to)
            };
        }
        Redirect::Here(to, data) => (*to, document(data.as_bytes(), tmp)?),
        Redirect::Read(to, path) => (*to, File::open(path)?.into()),
        Redirect::Write(to, path) | Redirect::Append(to, path) => {
            let append = matches!(redirect, Redirect::Append(..));
            let file = OpenOptions::new()
                .write(true)
                .create(true)
                .mode(0o666)
                .truncate(!append)
                .append(append)
                .open(path)?;
            (*to, file.into())
        }
    };
    if source.as_raw_fd() == destination {
        sys::set_cloexec(destination, false)?;
        let _ = source.into_raw_fd();
    } else {
        duplicate(source.as_raw_fd(), destination)?;
    }
    Ok(())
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
                Redirect::Read(a, "/dev/null".into()),
            ],
            OsStr::new("/tmp"),
        )
        .unwrap();
        let mut result = String::new();
        second.read_to_string(&mut result).unwrap();
        assert_eq!(result, "hello");
        let error = apply(&[Redirect::Write(a, "/".into())], OsStr::new("/tmp")).unwrap_err();
        assert!(error.to_string().starts_with("/: "));
        let error = apply(&[Redirect::Dup(a, i32::MAX)], OsStr::new("/tmp")).unwrap_err();
        assert!(error.to_string().contains(">&2147483647"));
    }
}
