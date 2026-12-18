//! Files held by a descriptor, for what is done as root in directories of
//! other users: they can put a link in the place of a file between two looks
//! at it, but not change what a descriptor leads to.

use std::ffi::{CString, OsString};
use std::fs::{self, DirBuilder, File, Metadata};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{chown, lchown, DirBuilderExt, MetadataExt};
use std::path::{Component, Path, PathBuf};

use crate::sys;

/// The most links followed on the way to a file.
const LINKS_MAX: usize = 32;

/// A file, or a link itself, whatever its name leads to by now.
pub struct Held(File);

impl From<File> for Held {
    fn from(file: File) -> Self {
        Self(file)
    }
}

impl Held {
    /// Change the held inode, including a symlink itself, without a second lookup.
    pub fn chown(&self, user: Option<u32>, group: Option<u32>) -> io::Result<()> {
        // SAFETY: the empty path selects the open descriptor.
        sys::check(unsafe {
            libc::fchownat(
                self.0.as_raw_fd(),
                c"".as_ptr(),
                user.unwrap_or(u32::MAX),
                group.unwrap_or(u32::MAX),
                libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
            )
        })
        .map(drop)
    }

    /// Holds what is at `path`. A link there is not followed.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Held> {
        // musl counts `O_PATH` to the access mode, which the standard library
        // lets nobody set.
        const FLAGS: libc::c_int = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let path = CString::new(path.as_ref().as_os_str().as_bytes())?;
        // SAFETY: `path` outlives the call.
        let fd = sys::owned(unsafe { libc::open(path.as_ptr(), FLAGS) })?;
        Ok(Held(File::from(fd)))
    }

    /// A path to the file that nobody can change.
    pub fn path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.0.as_raw_fd()))
    }

    pub fn metadata(&self) -> io::Result<Metadata> {
        self.0.metadata()
    }

    /// The paths of what is in the directory.
    pub fn entries(&self) -> io::Result<Vec<PathBuf>> {
        let here = self.path();
        fs::read_dir(&here)?
            .map(|entry| Ok(here.join(entry?.file_name())))
            .collect()
    }

    /// Gives the directory and all in it to a user, following no link.
    pub fn give(&self, uid: u32, gid: u32) -> io::Result<()> {
        chown(self.path(), Some(uid), Some(gid))?;
        for path in self.entries()? {
            let held = match Held::open(&path) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                held => held?,
            };
            match held.metadata()?.is_dir() {
                true => held.give(uid, gid)?,
                false => lchown(&path, Some(uid), Some(gid))?,
            }
        }
        Ok(())
    }
}

/// Holds the directory at the absolute `path`. Fails where a user could have
/// chosen the way: at a link that is not root's, and at what another user has
/// in a directory that is not root's. With `make`, directories that are
/// missing are made, the last with that mode.
pub fn reach(path: &Path, make: Option<u32>) -> io::Result<Held> {
    let mut ahead: Vec<OsString> = names(path);
    let mut here = Held::open("/")?;
    let mut links = 0;
    while let Some(name) = ahead.pop() {
        if name == "/" {
            here = Held::open("/")?;
            continue;
        }
        let place = here.path().join(&name);
        let mut made = false;
        let next = match (Held::open(&place), make) {
            (Err(error), Some(mode)) if error.kind() == io::ErrorKind::NotFound => {
                let mode = if ahead.is_empty() { mode } else { 0o755 };
                match DirBuilder::new().mode(mode).create(&place) {
                    Ok(()) => made = true,
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(error),
                }
                Held::open(&place)?
            }
            (next, _) => next?,
        };
        let (above, found) = (here.metadata()?, next.metadata()?);
        if above.uid() != 0 && above.uid() != found.uid() && !made {
            return Err(refused("on the way is another user's file"));
        }
        if !found.is_symlink() {
            here = next;
            continue;
        }
        if found.uid() != 0 {
            return Err(refused("on the way is a user's link"));
        }
        links += 1;
        if links > LINKS_MAX {
            return Err(io::Error::from_raw_os_error(libc::ELOOP));
        }
        ahead.extend(names(&fs::read_link(&place)?));
    }
    match here.metadata()?.is_dir() {
        true => Ok(here),
        false => Err(io::Error::from_raw_os_error(libc::ENOTDIR)),
    }
}

/// The steps to `path`, the first one last.
fn names(path: &Path) -> Vec<OsString> {
    let steps = path.components().rev();
    steps
        .filter(|step| *step != Component::CurDir)
        .map(|step| step.as_os_str().to_owned())
        .collect()
}

fn refused(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, why)
}
